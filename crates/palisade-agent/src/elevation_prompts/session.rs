//! Nonce-bound signed IPC prompt envelopes, in-memory suppression cache,
//! failed-authentication lockout enforcement, and audit records (#156).
//!
//! Key security guarantees:
//! - The agent signs every outgoing prompt request with a per-session HMAC key
//!   and a single-use nonce, and verifies the tray's response signature and
//!   nonce before accepting it.
//! - The agent **never** grants elevation from a tray "approved" reply alone:
//!   [`ElevationPromptSessionManager::complete_prompt`] always evaluates the
//!   policy step tree against agent-verified [`PromptStepEvidence`].
//! - `suppress_for_minutes` entries live strictly in agent memory (never
//!   persisted to disk) and expire against monotonic time.
//! - Lockout enforces `N` failed authentications (default 3) within `M` minutes
//!   (default 15) -> cooldown (default 15 minutes) per `(user_sid, app_sha256)`,
//!   emitting a [`LockoutEvent`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use palisade_core::platform::{Clock, MonotonicTime, UtcTime};
use palisade_policy::elevation_prompts::{
    MAX_SUPPRESS_MINUTES, PromptDefinition, PromptEvalOutcome, PromptEvaluation,
    PromptStepEvidence, PromptUserAction, StepFailureReason, evaluate_prompt,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use super::constant_time_eq;

/// Default failed-authentication lockout threshold (3 failures).
pub const DEFAULT_LOCKOUT_MAX_FAILURES: u32 = 3;
/// Default sliding window for counting failed authentications (15 minutes).
pub const DEFAULT_LOCKOUT_WINDOW_SECS: u64 = 15 * 60;
/// Default lockout cooldown duration (15 minutes).
pub const DEFAULT_LOCKOUT_COOLDOWN_SECS: u64 = 15 * 60;

const IPC_DOMAIN_REQUEST: &[u8] = b"palisade-elevation-prompt-req-v1\0";
const IPC_DOMAIN_RESPONSE: &[u8] = b"palisade-elevation-prompt-resp-v1\0";
const MICROS_PER_SEC: u64 = 1_000_000;
const MICROS_PER_MS: u64 = 1_000;

/// Errors raised by [`ElevationPromptSessionManager`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionError {
    /// Prompt nonce was empty or already issued.
    InvalidNonce,
    /// User + application is currently locked out after repeated failed
    /// authentications.
    LockedOut {
        /// Remaining lockout cooldown in seconds.
        remaining_secs: u64,
    },
    /// Response signature failed HMAC-SHA256 verification.
    InvalidSignature,
    /// Response nonce does not match any active pending prompt (or was
    /// replayed).
    UnknownOrReplayedNonce,
    /// Response `prompt_id` did not match the pending request's `prompt_id`.
    PromptIdMismatch,
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidNonce => f.write_str("prompt nonce must be non-empty and unique"),
            Self::LockedOut { remaining_secs } => {
                write!(
                    f,
                    "elevation locked out for this user and app ({remaining_secs}s remaining)"
                )
            }
            Self::InvalidSignature => f.write_str("IPC prompt envelope HMAC signature invalid"),
            Self::UnknownOrReplayedNonce => {
                f.write_str("IPC prompt response nonce is unknown or already consumed")
            }
            Self::PromptIdMismatch => {
                f.write_str("IPC prompt response prompt_id does not match pending request")
            }
        }
    }
}

impl std::error::Error for SessionError {}

/// Symmetric HMAC-SHA256 key authenticating agent <-> tray prompt IPC envelopes
/// (wiped on drop, redacted in `Debug`).
#[derive(Clone)]
pub struct IpcSigningKey(Zeroizing<[u8; 32]>);

impl IpcSigningKey {
    /// Constructs an IPC signing key from 32 random bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    fn sign_hex(&self, domain: &[u8], payload: &[u8]) -> String {
        let mac = hmac_sha256(&self.0[..], domain, payload);
        encode_hex(&mac)
    }

    fn verify_hex(&self, domain: &[u8], payload: &[u8], signature_hex: &str) -> bool {
        let expected = self.sign_hex(domain, payload);
        constant_time_eq(expected.as_bytes(), signature_hex.as_bytes())
    }
}

impl fmt::Debug for IpcSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IpcSigningKey(..)")
    }
}

/// Signed, nonce-bound prompt request sent from the agent to `palisade-tray`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPromptRequest {
    /// Single-use nonce binding request and response.
    pub nonce: String,
    /// Prompt definition ID.
    pub prompt_id: String,
    /// Triggering elevation rule ID.
    pub rule_id: String,
    /// Session user SID requesting elevation.
    pub session_user_sid: String,
    /// Target application SHA-256 hex digest.
    pub app_sha256: String,
    /// Issue timestamp (Unix seconds UTC).
    pub issued_at_unix_secs: i64,
    /// Expiry timestamp (`issued_at + timeout_seconds`, Unix seconds UTC).
    pub expires_at_unix_secs: i64,
    /// Whether the tray must present this prompt on the secure desktop.
    pub secure_desktop: bool,
    /// Lowercase hex HMAC-SHA256 signature over the canonical request fields.
    pub signature_hex: String,
}

impl SignedPromptRequest {
    fn canonical_bytes(&self) -> Vec<u8> {
        format!(
            "{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}",
            self.nonce,
            self.prompt_id,
            self.rule_id,
            self.session_user_sid,
            self.app_sha256,
            self.issued_at_unix_secs,
            self.expires_at_unix_secs,
            u8::from(self.secure_desktop),
        )
        .into_bytes()
    }

    /// Verifies this request's HMAC signature with `key`.
    #[must_use]
    pub fn verify(&self, key: &IpcSigningKey) -> bool {
        key.verify_hex(
            IPC_DOMAIN_REQUEST,
            &self.canonical_bytes(),
            &self.signature_hex,
        )
    }
}

/// Signed, nonce-bound prompt response returned from `palisade-tray` to the
/// agent.
///
/// Carrying `user_action = Submit` here is **never** sufficient for elevation;
/// the agent always validates credentials, tokens, and policy steps itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPromptResponse {
    /// Single-use nonce echoed from [`SignedPromptRequest`].
    pub nonce: String,
    /// Prompt definition ID echoed from [`SignedPromptRequest`].
    pub prompt_id: String,
    /// User's concluding interaction (`submit`, `cancel`, or `timeout`).
    pub user_action: PromptUserAction,
    /// Response timestamp (Unix seconds UTC).
    pub responded_at_unix_secs: i64,
    /// Lowercase hex HMAC-SHA256 signature over the canonical response fields.
    pub signature_hex: String,
}

impl SignedPromptResponse {
    /// Creates and signs a tray response with `key`.
    #[must_use]
    pub fn sign(
        key: &IpcSigningKey,
        nonce: impl Into<String>,
        prompt_id: impl Into<String>,
        user_action: PromptUserAction,
        responded_at_unix_secs: i64,
    ) -> Self {
        let mut resp = Self {
            nonce: nonce.into(),
            prompt_id: prompt_id.into(),
            user_action,
            responded_at_unix_secs,
            signature_hex: String::new(),
        };
        resp.signature_hex = key.sign_hex(IPC_DOMAIN_RESPONSE, &resp.canonical_bytes());
        resp
    }

    fn canonical_bytes(&self) -> Vec<u8> {
        let action_tag = match self.user_action {
            PromptUserAction::Submit => "submit",
            PromptUserAction::Cancel => "cancel",
            PromptUserAction::Timeout => "timeout",
        };
        format!(
            "{}\0{}\0{}\0{}",
            self.nonce, self.prompt_id, action_tag, self.responded_at_unix_secs
        )
        .into_bytes()
    }

    /// Verifies this response's HMAC signature with `key`.
    #[must_use]
    pub fn verify(&self, key: &IpcSigningKey) -> bool {
        key.verify_hex(
            IPC_DOMAIN_RESPONSE,
            &self.canonical_bytes(),
            &self.signature_hex,
        )
    }
}

/// Key identifying a suppressed MFA or re-auth step in agent memory.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SuppressionKey {
    /// Active session user SID.
    pub user_sid: String,
    /// Target application SHA-256 hex digest.
    pub app_sha256: String,
    /// Triggering elevation rule ID.
    pub rule_id: String,
    /// Suppressible step kind name (for example `"mfa_oidc"` or `"user_reauth"`).
    pub step_kind: String,
}

/// Strictly in-memory cache for `suppress_for_minutes` windows (#156).
///
/// Intentionally does not implement `Serialize`/`Deserialize` so suppression
/// grants are never written to disk.
#[derive(Clone, Debug, Default)]
pub struct SuppressionCache {
    entries: BTreeMap<SuppressionKey, u64>,
}

impl SuppressionCache {
    /// Records a suppression window for `key` lasting `suppress_for_minutes`
    /// (clamped to `0..=720`). A zero value is a no-op.
    pub fn record(
        &mut self,
        key: SuppressionKey,
        suppress_for_minutes: u16,
        now_mono: MonotonicTime,
    ) {
        if suppress_for_minutes == 0 {
            return;
        }
        let clamped_mins = u64::from(suppress_for_minutes.min(MAX_SUPPRESS_MINUTES));
        let duration_us = clamped_mins
            .saturating_mul(60)
            .saturating_mul(MICROS_PER_SEC);
        let expires_at = now_mono.0.saturating_add(duration_us);
        self.entries.insert(key, expires_at);
    }

    /// Returns `true` if `key` is currently within its monotonic suppression
    /// window.
    #[must_use]
    pub fn is_suppressed(&self, key: &SuppressionKey, now_mono: MonotonicTime) -> bool {
        self.entries
            .get(key)
            .is_some_and(|&expires_at| now_mono.0 < expires_at)
    }

    /// Collects every currently active suppressed step kind name for
    /// `(user_sid, app_sha256, rule_id)`.
    #[must_use]
    pub fn active_steps_for(
        &self,
        user_sid: &str,
        app_sha256: &str,
        rule_id: &str,
        now_mono: MonotonicTime,
    ) -> BTreeSet<String> {
        self.entries
            .iter()
            .filter(|(k, expires)| {
                now_mono.0 < **expires
                    && k.user_sid == user_sid
                    && k.app_sha256 == app_sha256
                    && k.rule_id == rule_id
            })
            .map(|(k, _)| k.step_kind.clone())
            .collect()
    }

    /// Removes all expired suppression entries.
    pub fn purge_expired(&mut self, now_mono: MonotonicTime) {
        self.entries.retain(|_, expires| now_mono.0 < *expires);
    }

    /// Number of currently stored entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when the cache has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Configuration for failed-authentication lockout enforcement (#156).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockoutConfig {
    /// Failed authentication attempts before lockout triggers (default 3).
    pub max_failures: u32,
    /// Sliding window in seconds over which failures are counted (default 900).
    pub window_secs: u64,
    /// Cooldown duration in seconds during which elevation is denied (default 900).
    pub cooldown_secs: u64,
}

impl Default for LockoutConfig {
    fn default() -> Self {
        Self {
            max_failures: DEFAULT_LOCKOUT_MAX_FAILURES,
            window_secs: DEFAULT_LOCKOUT_WINDOW_SECS,
            cooldown_secs: DEFAULT_LOCKOUT_COOLDOWN_SECS,
        }
    }
}

/// Current lockout status for a `(user_sid, app_sha256)` pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockoutStatus {
    /// Authentication attempts are permitted.
    Allowed,
    /// Elevation is temporarily denied due to repeated authentication failures.
    LockedOut {
        /// Remaining cooldown in seconds (rounded up, at least 1).
        remaining_secs: u64,
    },
}

/// Event emitted when a `(user_sid, app_sha256)` pair enters lockout.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockoutEvent {
    /// Locked-out user SID.
    pub user_sid: String,
    /// Target application SHA-256 hex digest.
    pub app_sha256: String,
    /// Number of failed authentications that triggered lockout.
    pub failure_count: u32,
    /// Lockout cooldown duration in seconds.
    pub cooldown_secs: u64,
    /// UTC timestamp when lockout started (Unix seconds).
    pub locked_at_unix_secs: i64,
}

#[derive(Clone, Debug, Default)]
struct LockoutEntry {
    failures_mono_us: VecDeque<u64>,
    locked_until_mono_us: Option<u64>,
}

/// Per-`(user_sid, app_sha256)` failed-authentication lockout tracker using
/// monotonic time.
#[derive(Clone, Debug)]
pub struct LockoutTracker {
    config: LockoutConfig,
    entries: BTreeMap<(String, String), LockoutEntry>,
}

impl LockoutTracker {
    /// Creates a new lockout tracker with `config`.
    #[must_use]
    pub fn new(config: LockoutConfig) -> Self {
        Self {
            config,
            entries: BTreeMap::new(),
        }
    }

    /// Checks whether `(user_sid, app_sha256)` is currently locked out.
    pub fn check(
        &mut self,
        user_sid: &str,
        app_sha256: &str,
        now_mono: MonotonicTime,
    ) -> LockoutStatus {
        let key = (user_sid.to_owned(), app_sha256.to_owned());
        let Some(entry) = self.entries.get_mut(&key) else {
            return LockoutStatus::Allowed;
        };
        if let Some(until) = entry.locked_until_mono_us {
            if now_mono.0 < until {
                let rem_us = until - now_mono.0;
                let remaining_secs = rem_us.div_ceil(MICROS_PER_SEC).max(1);
                return LockoutStatus::LockedOut { remaining_secs };
            }
            entry.locked_until_mono_us = None;
            entry.failures_mono_us.clear();
        }
        LockoutStatus::Allowed
    }

    /// Records a failed authentication attempt. Returns `Some(LockoutEvent)` if
    /// the attempt trips the lockout threshold.
    pub fn record_failure(
        &mut self,
        user_sid: &str,
        app_sha256: &str,
        now_mono: MonotonicTime,
        now_utc: UtcTime,
    ) -> Option<LockoutEvent> {
        if self.config.max_failures == 0 {
            return None;
        }
        let key = (user_sid.to_owned(), app_sha256.to_owned());
        let entry = self.entries.entry(key).or_default();

        let window_us = self.config.window_secs.saturating_mul(MICROS_PER_SEC);
        let cutoff = now_mono.0.saturating_sub(window_us);
        while entry
            .failures_mono_us
            .front()
            .is_some_and(|&ts| ts < cutoff)
        {
            entry.failures_mono_us.pop_front();
        }

        entry.failures_mono_us.push_back(now_mono.0);
        let count = u32::try_from(entry.failures_mono_us.len()).unwrap_or(u32::MAX);
        if count >= self.config.max_failures {
            let cooldown_us = self.config.cooldown_secs.saturating_mul(MICROS_PER_SEC);
            entry.locked_until_mono_us = Some(now_mono.0.saturating_add(cooldown_us));
            entry.failures_mono_us.clear();
            return Some(LockoutEvent {
                user_sid: user_sid.to_owned(),
                app_sha256: app_sha256.to_owned(),
                failure_count: count,
                cooldown_secs: self.config.cooldown_secs,
                locked_at_unix_secs: now_utc.unix_secs(),
            });
        }
        None
    }

    /// Clears recorded failures after a successful authentication.
    pub fn record_success(&mut self, user_sid: &str, app_sha256: &str) {
        self.entries
            .remove(&(user_sid.to_owned(), app_sha256.to_owned()));
    }
}

/// Button choice recorded in prompt audit logs (#156).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptButtonChoice {
    /// User clicked the primary button / pressed Enter.
    Ok,
    /// User clicked Cancel / pressed Esc.
    Cancel,
    /// Dialog closed due to timeout expiry.
    Timeout,
}

/// Final audit outcome for an elevation prompt (#156, #162).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptAuditOutcome {
    /// Prompt satisfied; elevation allowed to proceed.
    Approved,
    /// Prompt failed verification or validation.
    Denied,
    /// User explicitly cancelled (`cancelled_by_user`, distinct outcome #162).
    CancelledByUser,
    /// Prompt timed out before completion.
    TimedOut,
    /// Elevation blocked immediately by an active authentication lockout.
    LockedOut,
}

/// Non-secret OIDC MFA context included in prompt audit records (#156).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MfaAuditContext {
    /// Verified `iss` claim.
    pub issuer: String,
    /// Verified `sub` claim.
    pub subject: String,
    /// Verified `acr` claim, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    /// Verified `amr` values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,
}

/// Rich, secret-free audit record emitted for every elevation prompt outcome
/// (#156, ISM-1507, ISM-1509).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptAuditRecord {
    /// Prompt definition identifier.
    pub prompt_id: String,
    /// Triggering elevation rule identifier.
    pub rule_id: String,
    /// Requesting session user SID.
    pub user_sid: String,
    /// Target application SHA-256 hex digest.
    pub app_sha256: String,
    /// High-level prompt outcome (with `cancelled_by_user` distinct).
    pub outcome: PromptAuditOutcome,
    /// User's button choice (`ok`, `cancel`, or `timeout`).
    pub button_choice: PromptButtonChoice,
    /// Step types presented to the user.
    pub steps_presented: Vec<String>,
    /// Step types that passed verification (no secrets).
    pub steps_passed: Vec<String>,
    /// Step types satisfied via the in-memory `suppress_for_minutes` cache.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps_suppressed: Vec<String>,
    /// Business justification text (`None` when `anonymous_audit = true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub justification_text: Option<String>,
    /// Selected predefined reason identifier, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_reason_id: Option<String>,
    /// Ticket / change reference, if supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// Verified designated authoriser SID, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authoriser_sid: Option<String>,
    /// Whether `run_as_authoriser` was selected.
    #[serde(default)]
    pub run_as_authoriser: bool,
    /// Verified OIDC MFA claims (`iss`/`sub`/`acr`/`amr`), if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa: Option<MfaAuditContext>,
    /// Elapsed prompt interaction time in milliseconds.
    pub duration_ms: u64,
    /// UTC timestamp when the prompt concluded (Unix seconds).
    pub recorded_at_unix_secs: i64,
}

/// Result returned by [`ElevationPromptSessionManager::complete_prompt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptCompletion {
    /// Policy step-tree evaluation result.
    pub evaluation: PromptEvaluation,
    /// Secret-free audit record for the prompt interaction.
    pub audit_record: PromptAuditRecord,
    /// Present if this failed attempt tripped the lockout threshold.
    pub lockout_event: Option<LockoutEvent>,
}

#[derive(Clone, Debug)]
struct PendingPrompt {
    prompt_id: String,
    rule_id: String,
    session_user_sid: String,
    app_sha256: String,
    started_mono_us: u64,
    expires_mono_us: u64,
}

/// Agent-side session coordinator for elevation prompts (#156).
#[derive(Clone, Debug)]
pub struct ElevationPromptSessionManager {
    signing_key: IpcSigningKey,
    pending: BTreeMap<String, PendingPrompt>,
    suppression: SuppressionCache,
    lockout: LockoutTracker,
    anonymous_audit: bool,
}

impl ElevationPromptSessionManager {
    /// Creates a new prompt session manager.
    #[must_use]
    pub fn new(
        signing_key: IpcSigningKey,
        lockout_config: LockoutConfig,
        anonymous_audit: bool,
    ) -> Self {
        Self {
            signing_key,
            pending: BTreeMap::new(),
            suppression: SuppressionCache::default(),
            lockout: LockoutTracker::new(lockout_config),
            anonymous_audit,
        }
    }

    /// Returns a reference to the in-memory suppression cache.
    #[must_use]
    pub fn suppression_cache(&self) -> &SuppressionCache {
        &self.suppression
    }

    /// Returns a mutable reference to the lockout tracker.
    pub fn lockout_tracker_mut(&mut self) -> &mut LockoutTracker {
        &mut self.lockout
    }

    /// Issues a signed, nonce-bound [`SignedPromptRequest`] for the tray.
    ///
    /// Rejects immediately with [`SessionError::LockedOut`] if the user+app is
    /// in an active failed-auth cooldown.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::InvalidNonce`] or [`SessionError::LockedOut`].
    pub fn begin_prompt(
        &mut self,
        def: &PromptDefinition,
        nonce: impl Into<String>,
        rule_id: impl Into<String>,
        session_user_sid: impl Into<String>,
        app_sha256: impl Into<String>,
        clock: &dyn Clock,
    ) -> Result<SignedPromptRequest, SessionError> {
        let nonce = nonce.into();
        if nonce.trim().is_empty() || self.pending.contains_key(&nonce) {
            return Err(SessionError::InvalidNonce);
        }
        let user_sid = session_user_sid.into();
        let app_hash = app_sha256.into();
        let now_mono = clock.monotonic();
        let now_utc = clock.now_utc();

        if let LockoutStatus::LockedOut { remaining_secs } =
            self.lockout.check(&user_sid, &app_hash, now_mono)
        {
            return Err(SessionError::LockedOut { remaining_secs });
        }

        let issued_at = now_utc.unix_secs();
        let timeout_i64 = i64::from(def.timeout_seconds);
        let expires_at = issued_at.saturating_add(timeout_i64);
        let timeout_us = u64::from(def.timeout_seconds).saturating_mul(MICROS_PER_SEC);
        let rule_id = rule_id.into();

        self.pending.insert(
            nonce.clone(),
            PendingPrompt {
                prompt_id: def.id.clone(),
                rule_id: rule_id.clone(),
                session_user_sid: user_sid.clone(),
                app_sha256: app_hash.clone(),
                started_mono_us: now_mono.0,
                expires_mono_us: now_mono.0.saturating_add(timeout_us),
            },
        );

        let mut req = SignedPromptRequest {
            nonce,
            prompt_id: def.id.clone(),
            rule_id,
            session_user_sid: user_sid,
            app_sha256: app_hash,
            issued_at_unix_secs: issued_at,
            expires_at_unix_secs: expires_at,
            secure_desktop: def.secure_desktop,
            signature_hex: String::new(),
        };
        req.signature_hex = self
            .signing_key
            .sign_hex(IPC_DOMAIN_REQUEST, &req.canonical_bytes());
        Ok(req)
    }

    /// Verifies a signed tray response, consumes its single-use nonce, evaluates
    /// `def` against agent-verified `evidence` (augmented with active in-memory
    /// suppression hits), updates lockout and suppression caches, and builds
    /// the secret-free [`PromptAuditRecord`].
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] if the response HMAC is invalid, the nonce is
    /// unknown/replayed, or `prompt_id` mismatches.
    pub fn complete_prompt(
        &mut self,
        def: &PromptDefinition,
        response: &SignedPromptResponse,
        evidence: &PromptStepEvidence,
        clock: &dyn Clock,
    ) -> Result<PromptCompletion, SessionError> {
        if !response.verify(&self.signing_key) {
            return Err(SessionError::InvalidSignature);
        }
        let Some(pending) = self.pending.get(&response.nonce) else {
            return Err(SessionError::UnknownOrReplayedNonce);
        };
        if pending.prompt_id != response.prompt_id || pending.prompt_id != def.id {
            return Err(SessionError::PromptIdMismatch);
        }
        // Consume the single-use nonce now that signature + ID match.
        let Some(pending) = self.pending.remove(&response.nonce) else {
            return Err(SessionError::UnknownOrReplayedNonce);
        };

        let now_mono = clock.monotonic();
        let now_utc = clock.now_utc();
        let duration_ms = now_mono.0.saturating_sub(pending.started_mono_us) / MICROS_PER_MS;

        // Enforce server/agent-side monotonic timeout even if the tray reports Submit.
        let effective_action = if response.user_action == PromptUserAction::Submit
            && now_mono.0 > pending.expires_mono_us
        {
            PromptUserAction::Timeout
        } else {
            response.user_action
        };

        let mut merged_evidence = evidence.clone();
        if def.suppress_for_minutes > 0 {
            let cached = self.suppression.active_steps_for(
                &pending.session_user_sid,
                &pending.app_sha256,
                &pending.rule_id,
                now_mono,
            );
            merged_evidence.suppressed_steps.extend(cached);
        }

        let evaluation = evaluate_prompt(def, effective_action, &merged_evidence);

        let mut lockout_event = None;
        match evaluation.outcome {
            PromptEvalOutcome::Satisfied => {
                self.lockout
                    .record_success(&pending.session_user_sid, &pending.app_sha256);
                if def.suppress_for_minutes > 0 {
                    for &step_kind in &evaluation.steps_passed {
                        if is_suppressible_step_name(step_kind) {
                            self.suppression.record(
                                SuppressionKey {
                                    user_sid: pending.session_user_sid.clone(),
                                    app_sha256: pending.app_sha256.clone(),
                                    rule_id: pending.rule_id.clone(),
                                    step_kind: step_kind.to_owned(),
                                },
                                def.suppress_for_minutes,
                                now_mono,
                            );
                        }
                    }
                }
            }
            PromptEvalOutcome::Unsatisfied => {
                if has_auth_failure(&evaluation.failures) {
                    lockout_event = self.lockout.record_failure(
                        &pending.session_user_sid,
                        &pending.app_sha256,
                        now_mono,
                        now_utc,
                    );
                }
            }
            PromptEvalOutcome::CancelledByUser | PromptEvalOutcome::TimedOut => {}
        }

        let button_choice = match effective_action {
            PromptUserAction::Submit => PromptButtonChoice::Ok,
            PromptUserAction::Cancel => PromptButtonChoice::Cancel,
            PromptUserAction::Timeout => PromptButtonChoice::Timeout,
        };
        let outcome = match evaluation.outcome {
            PromptEvalOutcome::Satisfied => PromptAuditOutcome::Approved,
            PromptEvalOutcome::Unsatisfied => PromptAuditOutcome::Denied,
            PromptEvalOutcome::CancelledByUser => PromptAuditOutcome::CancelledByUser,
            PromptEvalOutcome::TimedOut => PromptAuditOutcome::TimedOut,
        };

        let (justification_text, selected_reason_id, ticket_ref) =
            match &merged_evidence.justification {
                Some(j) => (
                    if self.anonymous_audit || j.text.trim().is_empty() {
                        None
                    } else {
                        Some(j.text.clone())
                    },
                    j.selected_reason_id.clone(),
                    j.ticket_ref.clone(),
                ),
                None => (None, None, None),
            };

        let mfa = merged_evidence.mfa_oidc.as_ref().map(|o| MfaAuditContext {
            issuer: o.issuer.clone(),
            subject: o.subject.clone(),
            acr: o.acr.clone(),
            amr: o.amr.clone(),
        });

        let audit_record = PromptAuditRecord {
            prompt_id: def.id.clone(),
            rule_id: pending.rule_id,
            user_sid: pending.session_user_sid,
            app_sha256: pending.app_sha256,
            outcome,
            button_choice,
            steps_presented: evaluation
                .steps_presented
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            steps_passed: evaluation
                .steps_passed
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            steps_suppressed: evaluation
                .steps_suppressed
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            justification_text,
            selected_reason_id,
            ticket_ref,
            authoriser_sid: evaluation.effective_authoriser_sid.clone(),
            run_as_authoriser: evaluation.run_as_authoriser,
            mfa,
            duration_ms,
            recorded_at_unix_secs: now_utc.unix_secs(),
        };

        Ok(PromptCompletion {
            evaluation,
            audit_record,
            lockout_event,
        })
    }
}

fn is_suppressible_step_name(kind: &str) -> bool {
    matches!(
        kind,
        "user_reauth" | "mfa_oidc" | "mfa_radius" | "totp_offline"
    )
}

fn has_auth_failure(failures: &[StepFailureReason]) -> bool {
    failures.iter().any(|f| {
        matches!(
            f,
            StepFailureReason::DisallowedReauthMethod(_)
                | StepFailureReason::ReauthSidMismatch
                | StepFailureReason::AuthoriserCredentialsNotVerified
                | StepFailureReason::AuthoriserNotAuthorized
                | StepFailureReason::OidcNotVerified
                | StepFailureReason::OidcIdentityMismatch
                | StepFailureReason::RadiusNotVerified
                | StepFailureReason::TotpNotVerified
                | StepFailureReason::ChallengeResponseNotVerified
        )
    })
}

fn hmac_sha256(key: &[u8], domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut key_block = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad[..]);
    inner.update(domain);
    inner.update(payload);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad[..]);
    outer.update(inner_digest);
    let out_digest = outer.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&out_digest);
    out
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}
