//! Runtime session stores for active challenge/response grants (with 3-attempt
//! lockout), triggered armed-install windows, Run Now hash-verified launches,
//! block-storm coalescing, and multi-session / SYSTEM notification routing
//! (#121, #123, #146).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use palisade_proto::approvals::armed_install::{
    ActiveInstallerSession, ArmedInstall, ArmedInstallError, ArmedInstallEvent,
    ProcessTrustVerdict, TriggerLaunch, TriggerMatchResult,
};
use palisade_proto::approvals::challenge_response::{
    AllowedGrantPolicy, ChallengeAction, ChallengeAttemptTracker, ChallengeCode, ChallengeContext,
    ChildrenPolicy, CrError, EndpointCrKey, GrantPeriod, GrantSpec, LockoutDecision, LockoutPolicy,
    ProactiveGrant, ResponseCode, SignedPalGrant,
};
use palisade_proto::approvals::model::RunNowToken;
use palisade_proto::pki::daily_code::UtcDay;
use serde::{Deserialize, Serialize};

/// Block-storm coalescing window per `(file_sha256, rule_id)` (30 seconds, #146).
pub const COALESCE_WINDOW_SECS: i64 = 30;
/// Global notification burst window (10 seconds, #146).
pub const GLOBAL_BURST_WINDOW_SECS: i64 = 10;
/// Global notification cap per 10 seconds (5 notifications, #146).
pub const GLOBAL_BURST_MAX_NOTIFICATIONS: usize = 5;
/// Maximum entries retained in each bounded C/R / `.palgrant` replay set (#121).
pub const MAX_REPLAY_ENTRIES: usize = 4_096;

#[derive(Clone, Debug)]
struct BoundedReplaySet<T: Ord + Clone> {
    entries: BTreeSet<T>,
    order: VecDeque<T>,
    cap: usize,
}

impl<T: Ord + Clone> BoundedReplaySet<T> {
    fn new(cap: usize) -> Self {
        Self {
            entries: BTreeSet::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
        }
    }

    fn contains(&self, value: &T) -> bool {
        self.entries.contains(value)
    }

    fn insert(&mut self, value: T) -> bool {
        if !self.entries.insert(value.clone()) {
            return false;
        }
        self.order.push_back(value);
        while self.order.len() > self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
        true
    }
}

/// Active local grant created by verified C/R response or `.palgrant` (#121).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveCrGrant {
    /// Unique grant identifier.
    pub grant_id: String,
    /// Optional target file SHA-256 hex (`None` only for high-risk proactive any-app grants).
    pub file_sha256_hex: Option<String>,
    /// Optional user SID binding.
    pub user_sid: Option<String>,
    /// Optional logon session ID binding (for `GrantPeriod::Session`).
    pub session_id: Option<u32>,
    /// Granted action (`Run` or `Elevate`).
    pub action: ChallengeAction,
    /// Child-process inheritance policy.
    pub children: ChildrenPolicy,
    /// Whether this grant is single-use (`Once`).
    pub one_shot: bool,
    /// Expiry timestamp (Unix seconds UTC); `None` for session-bound or one-shot grants.
    pub expires_at_unix_secs: Option<i64>,
    /// Origin (`"challenge_response"` or `"proactive_palgrant"`).
    pub issued_via: String,
    /// Whether already consumed or revoked.
    pub consumed_or_revoked: bool,
}

/// Telemetry events emitted by [`ActiveCrGrantStore`] (#121).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionGrantEvent {
    /// A C/R response or `.palgrant` created an active local grant.
    GrantCreated {
        /// Grant identifier.
        grant_id: String,
        /// Origin label.
        issued_via: String,
    },
    /// Three failed C/R attempts triggered a 1-hour lockout (`cr_attempts_exceeded`).
    CrAttemptsExceeded {
        /// Locked challenge nonce.
        request_id: u64,
        /// Unlock timestamp (Unix seconds UTC).
        unlock_at_unix_secs: i64,
    },
    /// Unexpired grants were cleared on policy update (`retain_grants_on_policy_update = false`).
    GrantsClearedOnPolicyUpdate {
        /// Number of grants cleared.
        cleared_count: usize,
    },
}

/// Agent-side runtime store for active C/R & `.palgrant` grants plus 3-attempt
/// lockout enforcement (#121).
#[derive(Clone, Debug)]
pub struct ActiveCrGrantStore {
    endpoint_id: String,
    attempts: ChallengeAttemptTracker,
    grants: Vec<ActiveCrGrant>,
    events: Vec<SessionGrantEvent>,
    redeemed_challenges: BoundedReplaySet<(u32, u64)>,
    imported_palgrants: BoundedReplaySet<String>,
}

impl ActiveCrGrantStore {
    /// Creates an empty grant store for `endpoint_id`.
    #[must_use]
    pub fn new(endpoint_id: impl Into<String>, lockout_policy: LockoutPolicy) -> Self {
        Self {
            endpoint_id: endpoint_id.into(),
            attempts: ChallengeAttemptTracker::new(lockout_policy),
            grants: Vec::new(),
            events: Vec::new(),
            redeemed_challenges: BoundedReplaySet::new(MAX_REPLAY_ENTRIES),
            imported_palgrants: BoundedReplaySet::new(MAX_REPLAY_ENTRIES),
        }
    }

    /// Drains emitted telemetry events.
    pub fn drain_events(&mut self) -> Vec<SessionGrantEvent> {
        std::mem::take(&mut self.events)
    }

    /// Verifies a user-entered 8-digit C/R response code against `endpoint_key`
    /// and `policy`, enforcing endpoint/challenge/action binding, one-shot
    /// replay protection, and 3-attempt lockout before creating a local grant (#121).
    #[allow(clippy::too_many_arguments)]
    pub fn redeem_challenge_response(
        &mut self,
        endpoint_key: &EndpointCrKey,
        ctx: &ChallengeContext,
        challenge: ChallengeCode,
        candidate_response: ResponseCode,
        policy: &AllowedGrantPolicy,
        session_id: u32,
        now_unix_secs: i64,
        today: UtcDay,
    ) -> Result<ActiveCrGrant, CrError> {
        if ctx.endpoint_id != self.endpoint_id {
            return Err(CrError::GrantNotApplicable("endpoint_id mismatch"));
        }
        if endpoint_key.compute_challenge(ctx) != challenge {
            return Err(CrError::GrantNotApplicable(
                "challenge does not match context",
            ));
        }
        let replay_key = (challenge.value(), ctx.request_id);
        if self.redeemed_challenges.contains(&replay_key) {
            return Err(CrError::GrantNotApplicable(
                "challenge response already redeemed",
            ));
        }

        self.attempts
            .check_not_locked(ctx.request_id, now_unix_secs)?;

        match endpoint_key.verify_response(challenge, candidate_response, policy, today) {
            Ok(spec) => {
                if spec.action != ctx.action {
                    return Err(CrError::GrantNotApplicable(
                        "response action does not match challenge action",
                    ));
                }
                self.redeemed_challenges.insert(replay_key);
                self.attempts.record_success(ctx.request_id);
                let grant = grant_from_spec(ctx, spec, session_id, now_unix_secs);
                self.events.push(SessionGrantEvent::GrantCreated {
                    grant_id: grant.grant_id.clone(),
                    issued_via: grant.issued_via.clone(),
                });
                self.grants.push(grant.clone());
                Ok(grant)
            }
            Err(CrError::InvalidResponse) => {
                match self.attempts.record_failure(ctx.request_id, now_unix_secs) {
                    LockoutDecision::AllowedRetry { .. } => Err(CrError::InvalidResponse),
                    LockoutDecision::LockedOut {
                        unlock_at_unix_secs,
                        emit_attempts_exceeded_event,
                    } => {
                        if emit_attempts_exceeded_event {
                            self.events.push(SessionGrantEvent::CrAttemptsExceeded {
                                request_id: ctx.request_id,
                                unlock_at_unix_secs,
                            });
                        }
                        Err(CrError::LockedOut {
                            unlock_at_unix_secs,
                        })
                    }
                }
            }
            Err(other) => Err(other),
        }
    }

    /// Imports and verifies a proactive Ed25519-signed `.palgrant` file (#121),
    /// rejecting duplicate or previously imported `grant_id`s even after
    /// `on_policy_update(false)`.
    pub fn import_palgrant(
        &mut self,
        signed: &SignedPalGrant,
        pinned_server_pubkey: &[u8; 32],
        now_unix_secs: i64,
    ) -> Result<ActiveCrGrant, CrError> {
        let proactive: ProactiveGrant =
            signed.verify_and_decode(pinned_server_pubkey, &self.endpoint_id, now_unix_secs)?;
        if proactive.grant_id.trim().is_empty() {
            return Err(CrError::GrantNotApplicable("empty grant_id"));
        }
        if self.imported_palgrants.contains(&proactive.grant_id) {
            return Err(CrError::GrantNotApplicable("palgrant already imported"));
        }
        self.imported_palgrants.insert(proactive.grant_id.clone());
        let grant = ActiveCrGrant {
            grant_id: proactive.grant_id,
            file_sha256_hex: proactive.file_sha256_hex.map(|h| h.to_ascii_lowercase()),
            user_sid: proactive.user_sid,
            session_id: None,
            action: proactive.action,
            children: proactive.children,
            one_shot: false,
            expires_at_unix_secs: Some(proactive.expires_at_unix_secs),
            issued_via: "proactive_palgrant".to_owned(),
            consumed_or_revoked: false,
        };
        self.events.push(SessionGrantEvent::GrantCreated {
            grant_id: grant.grant_id.clone(),
            issued_via: grant.issued_via.clone(),
        });
        self.grants.push(grant.clone());
        Ok(grant)
    }

    /// Checks whether a matching active grant permits `(file_sha256_hex, user_sid, session_id)`
    /// at `now_unix_secs`, consuming a `Once` grant on match.
    ///
    /// Blocklists ALWAYS win (#121, ADR 0004).
    pub fn check_and_consume(
        &mut self,
        file_sha256_hex: &str,
        user_sid: &str,
        session_id: u32,
        is_blocklisted: bool,
        now_unix_secs: i64,
    ) -> Option<ActiveCrGrant> {
        if is_blocklisted {
            return None;
        }
        let target_hash = file_sha256_hex.to_ascii_lowercase();
        for grant in &mut self.grants {
            if grant.consumed_or_revoked {
                continue;
            }
            if let Some(exp) = grant.expires_at_unix_secs
                && now_unix_secs >= exp
            {
                grant.consumed_or_revoked = true;
                continue;
            }
            if let Some(ref g_hash) = grant.file_sha256_hex
                && g_hash != &target_hash
            {
                continue;
            }
            if let Some(ref g_sid) = grant.user_sid
                && !g_sid.eq_ignore_ascii_case(user_sid)
            {
                continue;
            }
            if let Some(g_sess) = grant.session_id
                && g_sess != session_id
            {
                continue;
            }
            let matched = grant.clone();
            if grant.one_shot {
                grant.consumed_or_revoked = true;
            }
            return Some(matched);
        }
        None
    }

    /// Ends all session-scoped grants when a Windows logon session logs off (#121).
    pub fn on_session_logoff(&mut self, session_id: u32) {
        for grant in &mut self.grants {
            if grant.session_id == Some(session_id) {
                grant.consumed_or_revoked = true;
            }
        }
    }

    /// Handles policy version updates: by default (`retain_grants_on_policy_update = false`),
    /// removes all unexpired C/R grants (#121).
    pub fn on_policy_update(&mut self, retain_grants_on_policy_update: bool) {
        if !retain_grants_on_policy_update {
            let active_count = self
                .grants
                .iter()
                .filter(|g| !g.consumed_or_revoked)
                .count();
            self.grants.clear();
            if active_count > 0 {
                self.events
                    .push(SessionGrantEvent::GrantsClearedOnPolicyUpdate {
                        cleared_count: active_count,
                    });
            }
        }
    }
}

fn grant_from_spec(
    ctx: &ChallengeContext,
    spec: GrantSpec,
    session_id: u32,
    now_unix_secs: i64,
) -> ActiveCrGrant {
    let (one_shot, bound_session, expires_at) = match spec.period {
        GrantPeriod::Once => (true, None, None),
        GrantPeriod::Session => (false, Some(session_id), None),
        GrantPeriod::Hours(h) => (
            false,
            None,
            Some(now_unix_secs.saturating_add(i64::from(h) * 3_600)),
        ),
        GrantPeriod::Until { year, month, day } => {
            let end_of_day = UtcDay::new(year, month, day)
                .map(|d| d.to_unix_days().saturating_add(1).saturating_mul(86_400))
                .unwrap_or(now_unix_secs);
            (false, None, Some(end_of_day))
        }
    };
    ActiveCrGrant {
        grant_id: format!("cr-{}-{now_unix_secs}", ctx.request_id),
        file_sha256_hex: Some(hex_lower(&ctx.file_sha256)),
        user_sid: Some(ctx.user_sid.clone()),
        session_id: bound_session,
        action: spec.action,
        children: spec.children,
        one_shot,
        expires_at_unix_secs: expires_at,
        issued_via: "challenge_response".to_owned(),
        consumed_or_revoked: false,
    }
}

/// Agent-side runtime tracker for multiple armed installs and fired chained
/// installer sessions (#123).
#[derive(Clone, Debug, Default)]
pub struct ArmedInstallRuntime {
    armed: BTreeMap<String, ArmedInstall>,
    sessions: BTreeMap<String, ActiveInstallerSession>,
    events: Vec<ArmedInstallEvent>,
}

impl ArmedInstallRuntime {
    /// Arms a validated [`ArmedInstall`] on this endpoint.
    pub fn arm(&mut self, install: ArmedInstall) -> Result<(), ArmedInstallError> {
        install.validate()?;
        self.events.push(install.created_event());
        self.armed.insert(install.id.clone(), install);
        Ok(())
    }

    /// Evaluates a process launch against all armed installs. On exact match,
    /// consumes the armed install (one-shot) and opens a chained installer session.
    pub fn on_trigger_launch(&mut self, launch: &TriggerLaunch) -> Option<String> {
        let mut matched_id: Option<String> = None;
        let mut expired_ids = Vec::new();

        for (id, arm) in &self.armed {
            match arm.matches_trigger(launch) {
                TriggerMatchResult::Matched => {
                    matched_id = Some(id.clone());
                    break;
                }
                TriggerMatchResult::ArmExpired => {
                    expired_ids.push(id.clone());
                }
                TriggerMatchResult::NoMatch
                | TriggerMatchResult::BlockedByBlocklist
                | TriggerMatchResult::BlockedByExplicitDeny => {}
            }
        }

        for id in expired_ids {
            if let Some(arm) = self.armed.remove(&id) {
                self.events.push(ArmedInstallEvent::ExpiredUnused {
                    armed_install_id: arm.id,
                    request_id: arm.request_id,
                    expired_at_unix_secs: arm.arm_expires_at_unix_secs,
                });
            }
        }

        let id = matched_id?;
        let arm = self.armed.remove(&id)?;
        let (session, fired_evt) = arm.fire(launch);
        let session_id = session.armed_install_id.clone();
        self.events.push(fired_evt);
        self.sessions.insert(session_id.clone(), session);
        Some(session_id)
    }

    /// Evaluates a child process spawn across all live installer sessions.
    pub fn on_process_spawn(
        &mut self,
        pid: u32,
        parent_pid: u32,
        image_name_or_path: &str,
        is_blocklisted: bool,
        is_explicit_deny: bool,
        now_unix_secs: i64,
    ) -> ProcessTrustVerdict {
        if is_blocklisted {
            return ProcessTrustVerdict::BlockedByBlocklist;
        }
        if is_explicit_deny {
            return ProcessTrustVerdict::BlockedByExplicitDeny;
        }
        for session in self.sessions.values_mut() {
            let verdict = session.on_process_spawn(
                pid,
                parent_pid,
                image_name_or_path,
                is_blocklisted,
                is_explicit_deny,
                now_unix_secs,
            );
            if verdict != ProcessTrustVerdict::NotInInstallerTree {
                return verdict;
            }
        }
        ProcessTrustVerdict::NotInInstallerTree
    }

    /// Records a file write; returns `true` if any active installer session tagged it.
    pub fn on_file_write(&mut self, writer_pid: u32, path: &str, now_unix_secs: i64) -> bool {
        self.sessions
            .values_mut()
            .any(|s| s.on_file_write(writer_pid, path, now_unix_secs))
    }

    /// Records a process exit across all active installer sessions.
    pub fn on_process_exit(&mut self, pid: u32, now_unix_secs: i64) {
        let mut ended = Vec::new();
        for (id, session) in &mut self.sessions {
            if let Some(evt) = session.on_process_exit(pid, now_unix_secs) {
                self.events.push(evt);
                ended.push(id.clone());
            }
        }
        for id in ended {
            self.sessions.remove(&id);
        }
    }

    /// Sweeps expired unused arms and expired active sessions at `now_unix_secs`.
    pub fn sweep_expired(&mut self, now_unix_secs: i64) {
        let expired_arms: Vec<String> = self
            .armed
            .iter()
            .filter(|(_, a)| now_unix_secs >= a.arm_expires_at_unix_secs)
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired_arms {
            if let Some(arm) = self.armed.remove(&id) {
                self.events.push(ArmedInstallEvent::ExpiredUnused {
                    armed_install_id: arm.id,
                    request_id: arm.request_id,
                    expired_at_unix_secs: arm.arm_expires_at_unix_secs,
                });
            }
        }

        let mut ended_sessions = Vec::new();
        for (id, session) in &mut self.sessions {
            if let Some(evt) = session.check_expiry(now_unix_secs) {
                self.events.push(evt);
                ended_sessions.push(id.clone());
            }
        }
        for id in ended_sessions {
            self.sessions.remove(&id);
        }
    }

    /// Drains lifecycle events emitted since the last call.
    pub fn drain_events(&mut self) -> Vec<ArmedInstallEvent> {
        std::mem::take(&mut self.events)
    }

    /// Number of currently armed, unfired installs.
    #[must_use]
    pub fn armed_count(&self) -> usize {
        self.armed.len()
    }

    /// Number of currently live installer sessions.
    #[must_use]
    pub fn active_session_count(&self) -> usize {
        self.sessions.len()
    }
}

/// Errors returned when executing a "Run Now" launch (#141, #146).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunNowError {
    /// Unknown or already-consumed one-time token.
    InvalidOrConsumedToken,
    /// Token has expired (default 15 minutes).
    TokenExpired,
    /// Calling user SID does not match the requesting user SID bound to the token.
    UserMismatch,
    /// File could not be hashed on disk prior to launch.
    HashReadFailed(String),
    /// On-disk SHA-256 changed since approval; launch refused for TOCTOU safety!
    FileHashChanged {
        /// Expected SHA-256 hex.
        expected: String,
        /// Observed SHA-256 hex.
        actual: String,
    },
    /// OS launcher failed to spawn the process as the user.
    LaunchFailed(String),
}

/// Execution receipt returned after a verified Run Now launch (#141, #146).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunNowReceipt {
    /// Launched file path.
    pub file_path: String,
    /// Verified SHA-256 hex.
    pub verified_sha256: String,
    /// Spawned PID reported by the launcher.
    pub launched_pid: u32,
}

/// Platform/test contract for hashing and launching a file as the requesting user (#141, #146).
pub trait RunNowLauncher {
    /// Computes the current lowercase hex SHA-256 of `file_path` on disk.
    fn compute_file_sha256(&self, file_path: &str) -> Result<String, String>;

    /// Launches `file_path` in the requesting user's interactive session, returning the spawned PID.
    fn launch_as_user(&self, file_path: &str, user_sid: &str) -> Result<u32, String>;
}

/// Stores one-time [`RunNowToken`]s and enforces single-use, user-binding,
/// expiry, and pre-launch SHA-256 re-verification (#141, #146).
#[derive(Clone, Debug, Default)]
pub struct RunNowTokenStore {
    tokens: BTreeMap<String, RunNowToken>,
}

impl RunNowTokenStore {
    /// Registers a newly received one-time [`RunNowToken`].
    pub fn register(&mut self, token: RunNowToken) {
        self.tokens.insert(token.token.clone(), token);
    }

    /// Consumes `token_str`, verifies user SID, expiry, and live on-disk
    /// SHA-256 via `launcher`, and launches the file as the user.
    ///
    /// The token is consumed on lookup so failed hash/user attempts cannot
    /// probe or replay it.
    pub fn execute(
        &mut self,
        token_str: &str,
        caller_user_sid: &str,
        launcher: &dyn RunNowLauncher,
        now_unix_secs: i64,
    ) -> Result<RunNowReceipt, RunNowError> {
        let token = self
            .tokens
            .remove(token_str)
            .ok_or(RunNowError::InvalidOrConsumedToken)?;

        if now_unix_secs >= token.expires_at_unix_secs {
            return Err(RunNowError::TokenExpired);
        }
        if !token.user_sid.eq_ignore_ascii_case(caller_user_sid) {
            return Err(RunNowError::UserMismatch);
        }

        let actual_hash = launcher
            .compute_file_sha256(&token.file_path)
            .map_err(RunNowError::HashReadFailed)?;
        if !actual_hash.eq_ignore_ascii_case(&token.expected_sha256) {
            return Err(RunNowError::FileHashChanged {
                expected: token.expected_sha256,
                actual: actual_hash,
            });
        }

        let pid = launcher
            .launch_as_user(&token.file_path, &token.user_sid)
            .map_err(RunNowError::LaunchFailed)?;
        Ok(RunNowReceipt {
            file_path: token.file_path,
            verified_sha256: actual_hash.to_ascii_lowercase(),
            launched_pid: pid,
        })
    }
}

/// Coalesced block summary emitted by [`BlockStormCoalescer`] (#146).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoalescedBlock {
    /// Lowercase hex SHA-256.
    pub file_sha256: String,
    /// Blocking rule ID.
    pub rule_id: String,
    /// Total occurrences represented by this notification.
    pub count: u32,
}

/// Output of pushing one block event into [`BlockStormCoalescer`] (#146).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoalesceOutput {
    /// Emit this notification immediately.
    Emit(CoalescedBlock),
    /// Absorbed into an active 30-second coalescing bucket for `(sha256, rule_id)`.
    Coalesced {
        /// Cumulative count in the active 30-second window.
        count: u32,
    },
    /// Deferred by the global 5-notifications-per-10s cap; included in the next summary.
    RateLimitedIntoSummary {
        /// Number of currently suppressed summary items.
        suppressed_total: u32,
    },
}

#[derive(Clone, Debug)]
struct CoalesceBucket {
    window_start_unix_secs: i64,
    count: u32,
}

/// Coalesces identical `(file_sha256, rule_id)` blocks within a 30-second
/// window and enforces the global 5-notifications-per-10-seconds cap (#146).
#[derive(Clone, Debug, Default)]
pub struct BlockStormCoalescer {
    buckets: BTreeMap<(String, String), CoalesceBucket>,
    recent_emits: VecDeque<i64>,
    suppressed_summary_count: u32,
}

impl BlockStormCoalescer {
    /// Processes a block event at `now_unix_secs`.
    pub fn record_block(
        &mut self,
        file_sha256: &str,
        rule_id: &str,
        now_unix_secs: i64,
    ) -> CoalesceOutput {
        let key = (file_sha256.to_ascii_lowercase(), rule_id.to_owned());

        // Check per-(hash, rule) 30s coalescing bucket first.
        if let Some(bucket) = self.buckets.get_mut(&key)
            && now_unix_secs.saturating_sub(bucket.window_start_unix_secs) < COALESCE_WINDOW_SECS
        {
            bucket.count = bucket.count.saturating_add(1);
            return CoalesceOutput::Coalesced {
                count: bucket.count,
            };
        }

        // Start a fresh 30s bucket.
        self.buckets.insert(
            key.clone(),
            CoalesceBucket {
                window_start_unix_secs: now_unix_secs,
                count: 1,
            },
        );

        // Enforce global 5/10s rate cap.
        let burst_cutoff = now_unix_secs.saturating_sub(GLOBAL_BURST_WINDOW_SECS);
        while self
            .recent_emits
            .front()
            .is_some_and(|&ts| ts <= burst_cutoff)
        {
            self.recent_emits.pop_front();
        }
        if self.recent_emits.len() >= GLOBAL_BURST_MAX_NOTIFICATIONS {
            self.suppressed_summary_count = self.suppressed_summary_count.saturating_add(1);
            return CoalesceOutput::RateLimitedIntoSummary {
                suppressed_total: self.suppressed_summary_count,
            };
        }

        self.recent_emits.push_back(now_unix_secs);
        CoalesceOutput::Emit(CoalescedBlock {
            file_sha256: key.0,
            rule_id: key.1,
            count: 1,
        })
    }

    /// Drains the count of rate-limited notifications accumulated for summary display.
    pub fn take_suppressed_summary_count(&mut self) -> u32 {
        std::mem::take(&mut self.suppressed_summary_count)
    }

    /// Returns the cumulative count for `(file_sha256, rule_id)` in its active window.
    #[must_use]
    pub fn active_count(&self, file_sha256: &str, rule_id: &str) -> u32 {
        self.buckets
            .get(&(file_sha256.to_ascii_lowercase(), rule_id.to_owned()))
            .map_or(0, |b| b.count)
    }
}

/// Routing policy for SYSTEM / session-0 blocks on multi-session hosts (#146).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemBlockRouting {
    /// Suppress SYSTEM-initiated block notifications (default).
    #[default]
    Suppress,
    /// Route SYSTEM blocks to the active physical console session only.
    ConsoleSession,
    /// Route SYSTEM blocks only to interactive sessions whose user is in `group_sid`.
    UsersInGroup(String),
    /// Broadcast SYSTEM blocks to all active interactive sessions.
    AllSessions,
}

/// Active interactive user session metadata known to the service (#146).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InteractiveSessionInfo {
    /// Windows session ID (`> 0`).
    pub session_id: u32,
    /// Whether this session is the physical console session.
    pub is_console: bool,
    /// Group SIDs present in this session's user token.
    pub group_sids: BTreeSet<String>,
}

/// Target interactive session IDs chosen by [`NotificationRouter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationTarget {
    /// Session IDs that should receive the notification (empty = suppressed).
    pub session_ids: Vec<u32>,
}

/// Routes block notifications across interactive sessions on RDS/multi-session
/// hosts without leaking another user's file paths (#146).
#[derive(Clone, Debug, Default)]
pub struct NotificationRouter {
    system_routing: SystemBlockRouting,
}

impl NotificationRouter {
    /// Creates a router with the given [`SystemBlockRouting`] policy.
    #[must_use]
    pub const fn new(system_routing: SystemBlockRouting) -> Self {
        Self { system_routing }
    }

    /// Computes destination interactive session IDs for an event originating in
    /// `origin_session_id` (`0` means SYSTEM / service process).
    #[must_use]
    pub fn route(
        &self,
        origin_session_id: u32,
        active_sessions: &[InteractiveSessionInfo],
    ) -> NotificationTarget {
        // User-session blocks ALWAYS route exclusively to that user's session.
        if origin_session_id != 0 {
            let exists = active_sessions
                .iter()
                .any(|s| s.session_id == origin_session_id);
            return NotificationTarget {
                session_ids: if exists {
                    vec![origin_session_id]
                } else {
                    Vec::new()
                },
            };
        }

        // Session 0 (SYSTEM / service): apply `system_block_routing`.
        let session_ids = match &self.system_routing {
            SystemBlockRouting::Suppress => Vec::new(),
            SystemBlockRouting::ConsoleSession => active_sessions
                .iter()
                .filter(|s| s.is_console)
                .map(|s| s.session_id)
                .collect(),
            SystemBlockRouting::UsersInGroup(group_sid) => active_sessions
                .iter()
                .filter(|s| {
                    s.group_sids
                        .iter()
                        .any(|g| g.eq_ignore_ascii_case(group_sid))
                })
                .map(|s| s.session_id)
                .collect(),
            SystemBlockRouting::AllSessions => {
                active_sessions.iter().map(|s| s.session_id).collect()
            }
        };
        NotificationTarget { session_ids }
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
    use palisade_proto::approvals::armed_install::{
        DEFAULT_ARM_WINDOW_SECS, DEFAULT_FIRE_DURATION_MINUTES,
    };
    use palisade_proto::approvals::challenge_response::TenantCrKey;

    struct FakeLauncher {
        current_hash: String,
    }

    impl RunNowLauncher for FakeLauncher {
        fn compute_file_sha256(&self, _file_path: &str) -> Result<String, String> {
            Ok(self.current_hash.clone())
        }

        fn launch_as_user(&self, _file_path: &str, _user_sid: &str) -> Result<u32, String> {
            Ok(4242)
        }
    }

    #[test]
    fn cr_grant_store_enforces_lockout_once_consumption_and_blocklist() {
        let tenant = TenantCrKey::from_bytes([0x33; 32]);
        let ep_key = tenant.derive_endpoint_key("ep-1").unwrap();
        let ctx = ChallengeContext {
            endpoint_id: "ep-1".to_owned(),
            request_id: 77,
            file_sha256: [0xab; 32],
            user_sid: "S-1-5-21-1-1001".to_owned(),
            action: ChallengeAction::Run,
        };
        let chal = ep_key.compute_challenge(&ctx);
        let spec = GrantSpec {
            period: GrantPeriod::Once,
            action: ChallengeAction::Run,
            children: ChildrenPolicy::None,
        };
        let good_resp = ep_key.compute_response(chal, &spec);
        let bad_resp = ResponseCode::parse("0000-0000").unwrap();
        let policy = AllowedGrantPolicy::default();
        let today = UtcDay::new(2026, 12, 6).unwrap();

        let mut store = ActiveCrGrantStore::new("ep-1", LockoutPolicy::default());
        // 3 bad attempts lock out and emit cr_attempts_exceeded.
        assert_eq!(
            store
                .redeem_challenge_response(&ep_key, &ctx, chal, bad_resp, &policy, 1, 1000, today,),
            Err(CrError::InvalidResponse)
        );
        assert_eq!(
            store
                .redeem_challenge_response(&ep_key, &ctx, chal, bad_resp, &policy, 1, 1001, today,),
            Err(CrError::InvalidResponse)
        );
        assert!(matches!(
            store
                .redeem_challenge_response(&ep_key, &ctx, chal, bad_resp, &policy, 1, 1002, today,),
            Err(CrError::LockedOut { .. })
        ));
        assert!(store.drain_events().iter().any(|e| matches!(
            e,
            SessionGrantEvent::CrAttemptsExceeded { request_id: 77, .. }
        )));

        // After 1 hour lockout lifts and valid response grants a Once permit.
        let grant = store
            .redeem_challenge_response(
                &ep_key,
                &ctx,
                chal,
                good_resp,
                &policy,
                1,
                1002 + 3_600,
                today,
            )
            .unwrap();
        assert!(grant.one_shot);

        let hash_hex = hex_lower(&ctx.file_sha256);
        // Blocklisted file never gets allowed even with grant.
        assert!(
            store
                .check_and_consume(&hash_hex, &ctx.user_sid, 1, true, 5000)
                .is_none()
        );
        // First non-blocklisted launch succeeds and consumes Once grant.
        assert!(
            store
                .check_and_consume(&hash_hex, &ctx.user_sid, 1, false, 5000)
                .is_some()
        );
        // Second launch is blocked again.
        assert!(
            store
                .check_and_consume(&hash_hex, &ctx.user_sid, 1, false, 5001)
                .is_none()
        );
    }

    #[test]
    fn cr_grant_store_verifies_endpoint_challenge_action_and_blocks_replays() {
        let tenant = TenantCrKey::from_bytes([0x44; 32]);
        let ep_key = tenant.derive_endpoint_key("ep-1").unwrap();
        let benign_ctx = ChallengeContext {
            endpoint_id: "ep-1".to_owned(),
            request_id: 901,
            file_sha256: [0x11; 32],
            user_sid: "S-1-5-21-1-1001".to_owned(),
            action: ChallengeAction::Run,
        };
        let chal = ep_key.compute_challenge(&benign_ctx);
        let run_once = GrantSpec {
            period: GrantPeriod::Once,
            action: ChallengeAction::Run,
            children: ChildrenPolicy::None,
        };
        let elevate_once = GrantSpec {
            period: GrantPeriod::Once,
            action: ChallengeAction::Elevate,
            children: ChildrenPolicy::None,
        };
        let run_resp = ep_key.compute_response(chal, &run_once);
        let elevate_resp = ep_key.compute_response(chal, &elevate_once);
        let policy = AllowedGrantPolicy::default();
        let today = UtcDay::new(2026, 12, 6).unwrap();

        let mut store = ActiveCrGrantStore::new("ep-1", LockoutPolicy::default());

        // 1. Wrong endpoint_id in context is rejected.
        let mut wrong_ep_ctx = benign_ctx.clone();
        wrong_ep_ctx.endpoint_id = "ep-other".to_owned();
        assert!(matches!(
            store.redeem_challenge_response(
                &ep_key,
                &wrong_ep_ctx,
                chal,
                run_resp,
                &policy,
                1,
                1_000,
                today,
            ),
            Err(CrError::GrantNotApplicable("endpoint_id mismatch"))
        ));

        // 2. Forged context substituting arbitrary file SHA-256 or user SID
        // paired with benign (challenge, response) is rejected.
        let mut forged_file_ctx = benign_ctx.clone();
        forged_file_ctx.file_sha256 = [0xee; 32];
        assert!(matches!(
            store.redeem_challenge_response(
                &ep_key,
                &forged_file_ctx,
                chal,
                run_resp,
                &policy,
                1,
                1_001,
                today,
            ),
            Err(CrError::GrantNotApplicable(
                "challenge does not match context"
            ))
        ));
        let mut forged_user_ctx = benign_ctx.clone();
        forged_user_ctx.user_sid = "S-1-5-21-1-9999".to_owned();
        assert!(matches!(
            store.redeem_challenge_response(
                &ep_key,
                &forged_user_ctx,
                chal,
                run_resp,
                &policy,
                1,
                1_002,
                today,
            ),
            Err(CrError::GrantNotApplicable(
                "challenge does not match context"
            ))
        ));

        // 3. Action escalation (Run challenge paired with Elevate response) is rejected.
        assert!(matches!(
            store.redeem_challenge_response(
                &ep_key,
                &benign_ctx,
                chal,
                elevate_resp,
                &policy,
                1,
                1_003,
                today,
            ),
            Err(CrError::GrantNotApplicable(
                "response action does not match challenge action"
            ))
        ));

        // 4. Legitimate redemption succeeds once, consumes Once grant, and
        // cannot be re-redeemed before OR after on_policy_update(false).
        let grant = store
            .redeem_challenge_response(
                &ep_key,
                &benign_ctx,
                chal,
                run_resp,
                &policy,
                1,
                1_010,
                today,
            )
            .unwrap();
        assert_eq!(grant.action, ChallengeAction::Run);
        let benign_hex = hex_lower(&benign_ctx.file_sha256);
        assert!(
            store
                .check_and_consume(&benign_hex, &benign_ctx.user_sid, 1, false, 1_011)
                .is_some()
        );
        assert!(matches!(
            store.redeem_challenge_response(
                &ep_key,
                &benign_ctx,
                chal,
                run_resp,
                &policy,
                1,
                1_012,
                today,
            ),
            Err(CrError::GrantNotApplicable(
                "challenge response already redeemed"
            ))
        ));
        store.on_policy_update(false);
        assert!(matches!(
            store.redeem_challenge_response(
                &ep_key,
                &benign_ctx,
                chal,
                run_resp,
                &policy,
                1,
                1_013,
                today,
            ),
            Err(CrError::GrantNotApplicable(
                "challenge response already redeemed"
            ))
        ));
    }

    #[test]
    fn import_palgrant_rejects_replay_across_policy_update() {
        // RFC 8410 Ed25519 PKCS#8 v1 wrapper + deterministic 32-byte test seed.
        let mut pkcs8 = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        pkcs8.extend_from_slice(&[0x5au8; 32]);
        let pubkey = SignedPalGrant::ed25519_public_key_from_pkcs8(&pkcs8).unwrap();

        let proactive = ProactiveGrant {
            grant_id: "pg-unique-1".to_owned(),
            endpoint_id: "ep-1".to_owned(),
            user_sid: Some("S-1-5-21-1-1001".to_owned()),
            file_sha256_hex: Some("aa".repeat(32)),
            action: ChallengeAction::Run,
            children: ChildrenPolicy::None,
            issued_at_unix_secs: 1_000,
            expires_at_unix_secs: 10_000,
            issued_by: "admin@example.test".to_owned(),
            reason: "offline approval".to_owned(),
        };
        let signed = SignedPalGrant::sign_ed25519(&proactive, &pkcs8).unwrap();

        let mut store = ActiveCrGrantStore::new("ep-1", LockoutPolicy::default());
        let imported = store.import_palgrant(&signed, &pubkey, 2_000).unwrap();
        assert_eq!(imported.grant_id, "pg-unique-1");

        // Immediate duplicate import is rejected.
        assert_eq!(
            store.import_palgrant(&signed, &pubkey, 2_001),
            Err(CrError::GrantNotApplicable("palgrant already imported"))
        );

        // Clearing grants on policy update removes the active grant but keeps
        // the replay entry so the cleared .palgrant cannot be re-imported.
        store.on_policy_update(false);
        assert!(
            store
                .check_and_consume(&"aa".repeat(32), "S-1-5-21-1-1001", 1, false, 2_002)
                .is_none()
        );
        assert_eq!(
            store.import_palgrant(&signed, &pubkey, 2_003),
            Err(CrError::GrantNotApplicable("palgrant already imported"))
        );
    }

    #[test]
    fn run_now_re_verifies_sha256_and_consumes_token_once() {
        let mut store = RunNowTokenStore::default();
        store.register(RunNowToken {
            token: "rn-1".to_owned(),
            file_path: r"C:\Tools\app.exe".to_owned(),
            expected_sha256: "aa".repeat(32),
            user_sid: "S-1-5-21-1-1001".to_owned(),
            expires_at_unix_secs: 2000,
        });

        let tampered = FakeLauncher {
            current_hash: "ff".repeat(32),
        };
        assert!(matches!(
            store.execute("rn-1", "S-1-5-21-1-1001", &tampered, 1500),
            Err(RunNowError::FileHashChanged { .. })
        ));
        // Token was consumed on attempt.
        assert_eq!(
            store.execute("rn-1", "S-1-5-21-1-1001", &tampered, 1501),
            Err(RunNowError::InvalidOrConsumedToken)
        );

        // Fresh token with matching hash succeeds.
        store.register(RunNowToken {
            token: "rn-2".to_owned(),
            file_path: r"C:\Tools\app.exe".to_owned(),
            expected_sha256: "aa".repeat(32),
            user_sid: "S-1-5-21-1-1001".to_owned(),
            expires_at_unix_secs: 2000,
        });
        let clean = FakeLauncher {
            current_hash: "aa".repeat(32),
        };
        let receipt = store
            .execute("rn-2", "S-1-5-21-1-1001", &clean, 1500)
            .unwrap();
        assert_eq!(receipt.launched_pid, 4242);
    }

    #[test]
    fn block_storm_coalescer_handles_100_same_blocks_and_5_per_10s_global_cap() {
        let mut c = BlockStormCoalescer::default();
        assert!(matches!(
            c.record_block("aaaa", "rule-1", 100),
            CoalesceOutput::Emit(_)
        ));
        for i in 1..100u32 {
            assert_eq!(
                c.record_block("aaaa", "rule-1", 100 + i64::from(i % 5)),
                CoalesceOutput::Coalesced { count: i + 1 }
            );
        }
        assert_eq!(c.active_count("aaaa", "rule-1"), 100);

        // 4 more distinct hashes within 10s succeed (reaching global 5/10s cap).
        for idx in 1..=4 {
            assert!(matches!(
                c.record_block(&format!("hash-{idx}"), "rule-1", 102),
                CoalesceOutput::Emit(_)
            ));
        }
        // 6th distinct notification within 10s is rate-limited into summary.
        assert_eq!(
            c.record_block("hash-5", "rule-1", 103),
            CoalesceOutput::RateLimitedIntoSummary {
                suppressed_total: 1
            }
        );
    }

    #[test]
    fn multi_session_router_isolates_user_blocks_and_routes_system_blocks() {
        let sessions = vec![
            InteractiveSessionInfo {
                session_id: 1,
                is_console: true,
                group_sids: ["S-1-5-32-544".to_owned()].into_iter().collect(),
            },
            InteractiveSessionInfo {
                session_id: 2,
                is_console: false,
                group_sids: BTreeSet::new(),
            },
        ];

        // User block in session 2 NEVER leaks to session 1.
        let r_suppress = NotificationRouter::new(SystemBlockRouting::Suppress);
        assert_eq!(r_suppress.route(2, &sessions).session_ids, vec![2]);
        assert!(r_suppress.route(0, &sessions).session_ids.is_empty());

        let r_console = NotificationRouter::new(SystemBlockRouting::ConsoleSession);
        assert_eq!(r_console.route(0, &sessions).session_ids, vec![1]);

        let r_group =
            NotificationRouter::new(SystemBlockRouting::UsersInGroup("S-1-5-32-544".to_owned()));
        assert_eq!(r_group.route(0, &sessions).session_ids, vec![1]);

        let r_all = NotificationRouter::new(SystemBlockRouting::AllSessions);
        assert_eq!(r_all.route(0, &sessions).session_ids, vec![1, 2]);
    }

    #[test]
    fn armed_install_runtime_fires_once_and_expires_unused() {
        let mut rt = ArmedInstallRuntime::default();
        let arm = ArmedInstall {
            id: "arm-1".to_owned(),
            endpoint_id: "ep-1".to_owned(),
            file_sha256: [0x11; 32],
            file_display_path: r"C:\setup.exe".to_owned(),
            file_signer: None,
            user_sid: Some("S-1-5-21-1-1001".to_owned()),
            armed_at_unix_secs: 1000,
            arm_expires_at_unix_secs: 1000 + DEFAULT_ARM_WINDOW_SECS,
            fire_duration_minutes: DEFAULT_FIRE_DURATION_MINUTES,
            request_id: "req-1".to_owned(),
            approved_by: "admin".to_owned(),
            reason: "Install app".to_owned(),
            ticket_ref: None,
            self_approved: false,
            allow_shell_descendants: false,
            shell_descendant_reason: None,
        };
        rt.arm(arm).unwrap();
        assert_eq!(rt.armed_count(), 1);

        let launch = TriggerLaunch {
            process_id: 900,
            parent_pid: 10,
            image_sha256: [0x11; 32],
            msi_package_sha256: None,
            image_name: "setup.exe".to_owned(),
            user_sid: "S-1-5-21-1-1001".to_owned(),
            launched_at_unix_secs: 1200,
            is_blocklisted: false,
            is_explicit_deny: false,
        };
        assert_eq!(rt.on_trigger_launch(&launch).as_deref(), Some("arm-1"));
        assert_eq!(rt.armed_count(), 0);
        assert_eq!(rt.active_session_count(), 1);
        // Re-running does not fire a second time (one-shot).
        assert!(rt.on_trigger_launch(&launch).is_none());
    }
}
