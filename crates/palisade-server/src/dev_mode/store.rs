//! Tenant-isolated store for developer profiles, active dev-mode sessions,
//! per-user/per-device history, and top binaries allowed by dev allowances (#163).

#![forbid(unsafe_code)]

use crate::mgmt::tracked::{Part, Tracked, TrackedGuard, part};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::PoisonError;

use palisade_policy::dev_mode::{
    ActivationRequest, ClockSample, DevModeEndReason, DevModeError, DevModeSession, DevModeState,
    DevModeTransitionEvent, DevProfileLintReport, DeveloperProfile, DeviceContext, DeviceRiskLevel,
    EntryMethod, MAX_TENANT_DURATION_SECS, RenewalRequest, UserContext, lint_developer_profile,
};
use palisade_policy::model::Timestamp;
use serde::{Deserialize, Serialize};

/// Maximum number of developer-mode sessions retained per tenant.
pub const MAX_DEV_MODE_SESSIONS_PER_TENANT: usize = 5_000;
/// Maximum number of `(profile_id, sha256)` binary aggregates retained per tenant.
pub const MAX_DEV_MODE_BINARIES_PER_TENANT: usize = 10_000;
/// Maximum number of distinct users or devices tracked inside one binary aggregate.
pub const MAX_BINARY_DISTINCT_SETS: usize = 1_000;

/// Error returned by [`DevModeStore`] operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DevModeStoreError {
    /// Referenced developer profile does not exist in the tenant.
    ProfileNotFound(String),
    /// Referenced dev-mode session does not exist in the tenant.
    SessionNotFound(String),
    /// Profile failed blocking lint validation before storage.
    ProfileLintFailed(DevProfileLintReport),
    /// Active or pending session already exists for `(user_sid, logon_session_id, device_id)`.
    ActiveSessionExists {
        /// Existing session identifier.
        session_id: String,
    },
    /// Approver is the same principal as the requester or target developer.
    SelfApprovalNotAllowed,
    /// Invalid field in an incoming request.
    InvalidField(String),
    /// Policy-layer state machine, device guard, or eligibility failure.
    Policy(DevModeError),
}

impl fmt::Display for DevModeStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProfileNotFound(id) => write!(f, "developer profile '{id}' not found"),
            Self::SessionNotFound(id) => write!(f, "developer mode session '{id}' not found"),
            Self::ProfileLintFailed(report) => write!(
                f,
                "developer profile '{}' failed lint validation with {} error(s)",
                report.profile_id,
                report.errors().count()
            ),
            Self::ActiveSessionExists { session_id } => {
                write!(
                    f,
                    "a developer mode session ('{session_id}') is already open for this user session"
                )
            }
            Self::SelfApprovalNotAllowed => {
                f.write_str("approver cannot be the session requester or target user")
            }
            Self::InvalidField(msg) => f.write_str(msg),
            Self::Policy(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for DevModeStoreError {}

impl From<DevModeError> for DevModeStoreError {
    fn from(value: DevModeError) -> Self {
        Self::Policy(value)
    }
}

/// Outcome of upserting a developer profile in a tenant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileUpsertOutcome {
    /// Stored developer profile.
    pub profile: DeveloperProfile,
    /// Lint report (guaranteed error-free on `Ok`; may include warnings and standing-exception flags).
    pub lint: DevProfileLintReport,
}

/// Input to create/request a developer-mode session on the server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevModeRequestInput {
    /// Developer profile identifier.
    pub profile_id: String,
    /// Device runtime context (checked against hard device guard + profile scope).
    pub device: DeviceContext,
    /// User runtime context (checked against profile scope).
    pub user: UserContext,
    /// OS logon session identifier isolating the overlay on the endpoint.
    pub logon_session_id: String,
    /// Current device risk level (#157).
    #[serde(default)]
    pub device_risk: DeviceRiskLevel,
    /// Business justification.
    pub justification: String,
    /// Whether fresh MFA verification succeeded.
    #[serde(default)]
    pub mfa_verified: bool,
    /// Optional ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// Requested duration in seconds (`None` uses profile default of 8 h).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_secs: Option<u64>,
}

/// Server-tracked developer-mode session record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevModeSessionRecord {
    /// Owning tenant identifier.
    pub tenant_id: String,
    /// Unique session identifier.
    pub session_id: String,
    /// Developer profile identifier.
    pub profile_id: String,
    /// Device identifier.
    pub device_id: String,
    /// Device hostname.
    pub hostname: String,
    /// User SID.
    pub user_sid: String,
    /// Username.
    pub username: String,
    /// Logon session identifier.
    pub logon_session_id: String,
    /// Server-authenticated principal ID that submitted the request, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_by_id: Option<String>,
    /// Server-authenticated username that submitted the request, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_by: Option<String>,
    /// Underlying policy state machine snapshot.
    pub session: DevModeSession,
    /// UTC timestamp when the request was recorded.
    pub requested_at_utc: i64,
    /// UTC timestamp when the session ended/expired, if closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at_utc: Option<i64>,
    /// End reason once closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_reason: Option<DevModeEndReason>,
}

/// Per-user and per-device historical record of a developer-mode session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionHistoryEntry {
    /// Session identifier.
    pub session_id: String,
    /// Developer profile identifier.
    pub profile_id: String,
    /// Device identifier.
    pub device_id: String,
    /// Device hostname.
    pub hostname: String,
    /// User SID.
    pub user_sid: String,
    /// Username.
    pub username: String,
    /// Logon session identifier.
    pub logon_session_id: String,
    /// Current or terminal state.
    pub state: DevModeState,
    /// Latest justification supplied.
    pub justification: String,
    /// Approver or administrator actor, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver: Option<String>,
    /// Optional ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// Authorised duration in seconds.
    pub duration_secs: u64,
    /// `dev_mode_only` rule sets activated.
    pub activated_rule_sets: Vec<String>,
    /// Number of renewals performed.
    pub renewal_count: u32,
    /// Total dev-allowance execution matches recorded during the session.
    pub match_count: u64,
    /// Request timestamp (UTC seconds).
    pub requested_at_utc: i64,
    /// Activation timestamp (UTC seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_utc: Option<i64>,
    /// Expiry deadline (UTC seconds), while active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_utc: Option<i64>,
    /// End/expiry timestamp (UTC seconds), once closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at_utc: Option<i64>,
    /// Reason for closure, if closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_reason: Option<DevModeEndReason>,
}

impl From<&DevModeSessionRecord> for SessionHistoryEntry {
    fn from(rec: &DevModeSessionRecord) -> Self {
        Self {
            session_id: rec.session_id.clone(),
            profile_id: rec.profile_id.clone(),
            device_id: rec.device_id.clone(),
            hostname: rec.hostname.clone(),
            user_sid: rec.user_sid.clone(),
            username: rec.username.clone(),
            logon_session_id: rec.logon_session_id.clone(),
            state: rec.session.state,
            justification: rec.session.justification.clone(),
            approver: rec.session.approver.clone(),
            ticket_ref: rec.session.ticket_ref.clone(),
            duration_secs: rec.session.duration_secs,
            activated_rule_sets: rec.session.activated_rule_sets.clone(),
            renewal_count: rec.session.renewal_count,
            match_count: rec.session.match_count,
            requested_at_utc: rec.requested_at_utc,
            started_at_utc: rec.session.started_at_utc,
            expires_at_utc: rec.session.expires_at_utc,
            ended_at_utc: rec.ended_at_utc,
            end_reason: rec.end_reason,
        }
    }
}

/// Filter for listing active/open developer-mode sessions (`GET /api/v1/dev-mode/status`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DevModeStatusFilter {
    /// Optional exact user SID filter (case-insensitive).
    pub user_sid: Option<String>,
    /// Optional exact device ID filter.
    pub device_id: Option<String>,
    /// Optional state filter (`requested`, `active`, `expiring`, `suspended`).
    pub state: Option<DevModeState>,
}

/// Filter for querying per-user / per-device history (`GET /api/v1/dev-mode/history`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DevModeHistoryFilter {
    /// Optional user SID filter (case-insensitive).
    pub user_sid: Option<String>,
    /// Optional device ID filter.
    pub device_id: Option<String>,
    /// Optional maximum items returned (default 100, capped at 1000).
    pub limit: Option<usize>,
}

/// Unsampled dev-allowance execution telemetry submitted by an endpoint agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevAllowTelemetryInput {
    /// Active session identifier (when known; increments that session's match count).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Governing developer profile identifier.
    pub profile_id: String,
    /// Device identifier.
    pub device_id: String,
    /// User SID that executed the binary.
    pub user_sid: String,
    /// Normalised binary path allowed by a developer allowance.
    pub binary_path: String,
    /// Lowercase SHA-256 hex digest of the binary.
    pub sha256: String,
    /// Verified publisher, when signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Product name, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Execution timestamp (UTC seconds); defaults to server clock if omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurred_at_utc: Option<i64>,
}

/// Ranked entry returned by `GET /api/v1/dev-mode/top-binaries` to feed signing
/// or rule promotion (#168).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopBinarySummary {
    /// Normalised binary path.
    pub binary_path: String,
    /// Lowercase SHA-256 hex digest.
    pub sha256: String,
    /// Verified publisher, when signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Product name, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Developer profile under which the binary was allowed.
    pub profile_id: String,
    /// Total unsampled allow events observed.
    pub allow_count: u64,
    /// Distinct users who ran this binary under dev allowances.
    pub distinct_users: usize,
    /// Distinct devices where this binary ran under dev allowances.
    pub distinct_devices: usize,
    /// Most recent UTC timestamp (seconds) this binary was allowed.
    pub last_seen_utc: i64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct BinaryAggregate {
    binary_path: String,
    sha256: String,
    publisher: Option<String>,
    product: Option<String>,
    profile_id: String,
    allow_count: u64,
    users: BTreeSet<String>,
    devices: BTreeSet<String>,
    last_seen_utc: i64,
}

mod binaries_map {
    use std::collections::BTreeMap;
    use std::fmt;

    use serde::de::{MapAccess, SeqAccess, Visitor};
    use serde::ser::SerializeSeq;
    use serde::{Deserializer, Serializer};

    use super::BinaryAggregate;

    pub fn serialize<S: Serializer>(
        map: &BTreeMap<(String, String), BinaryAggregate>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(map.len()))?;
        for (k, v) in map {
            seq.serialize_element(&(k, v))?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<(String, String), BinaryAggregate>, D::Error> {
        struct BinariesVisitor;

        impl<'de> Visitor<'de> for BinariesVisitor {
            type Value = BTreeMap<(String, String), BinaryAggregate>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(
                    "a sequence of ((profile_id, sha256), aggregate) entries or an empty map",
                )
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = BTreeMap::new();
                while let Some((k, v)) =
                    seq.next_element::<((String, String), BinaryAggregate)>()?
                {
                    out.insert(k, v);
                }
                Ok(out)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                if map.next_entry::<String, serde_json::Value>()?.is_some() {
                    return Err(serde::de::Error::custom(
                        "non-empty map encoding is unsupported for dev_mode binaries",
                    ));
                }
                Ok(BTreeMap::new())
            }
        }

        deserializer.deserialize_any(BinariesVisitor)
    }
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct TenantDevModeState {
    profiles: BTreeMap<String, DeveloperProfile>,
    sessions: BTreeMap<String, DevModeSessionRecord>,
    /// Keyed by `(profile_id, sha256)`.
    #[serde(default, with = "binaries_map")]
    binaries: BTreeMap<(String, String), BinaryAggregate>,
}

fn normalize_forbidden_device_tags(tags: &mut Vec<String>) {
    let mut extras = Vec::new();
    for tag in tags.iter() {
        let norm: String = tag
            .trim()
            .chars()
            .map(|c| match c {
                '-' | ' ' => '_',
                other => other.to_ascii_lowercase(),
            })
            .collect();
        match norm.as_str() {
            "dc" | "domain_controller" => extras.push("server".to_owned()),
            "paw" => extras.push("privileged_access_workstation".to_owned()),
            _ => {}
        }
    }
    for extra in extras {
        if !tags.iter().any(|t| t.eq_ignore_ascii_case(&extra)) {
            tags.push(extra);
        }
    }
}

fn evict_excess_sessions(tenant: &mut TenantDevModeState, keep_session_id: &str) {
    if tenant.sessions.len() <= MAX_DEV_MODE_SESSIONS_PER_TENANT {
        return;
    }
    let excess = tenant.sessions.len() - MAX_DEV_MODE_SESSIONS_PER_TENANT;
    let mut candidates: Vec<((u8, i64, i64), String)> = tenant
        .sessions
        .iter()
        .filter(|(id, _)| id.as_str() != keep_session_id)
        .map(|(id, rec)| {
            // Prefer evicting closed (`Off`) sessions before open sessions.
            let tier = u8::from(rec.session.state != DevModeState::Off);
            let ts = rec.ended_at_utc.unwrap_or(rec.requested_at_utc);
            ((tier, ts, rec.requested_at_utc), id.clone())
        })
        .collect();
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (_, evict_id) in candidates.into_iter().take(excess) {
        tenant.sessions.remove(&evict_id);
    }
}

fn evict_excess_binaries(tenant: &mut TenantDevModeState, keep_key: &(String, String)) {
    if tenant.binaries.len() <= MAX_DEV_MODE_BINARIES_PER_TENANT {
        return;
    }
    let excess = tenant.binaries.len() - MAX_DEV_MODE_BINARIES_PER_TENANT;
    let mut candidates: Vec<((i64, u64), (String, String))> = tenant
        .binaries
        .iter()
        .filter(|(k, _)| *k != keep_key)
        .map(|(k, agg)| ((agg.last_seen_utc, agg.allow_count), k.clone()))
        .collect();
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (_, evict_key) in candidates.into_iter().take(excess) {
        tenant.binaries.remove(&evict_key);
    }
}

/// Thread-safe, tenant-isolated store backing all `/api/v1/dev-mode/*` endpoints.
#[derive(Debug, Default)]
pub struct DevModeStore {
    tenants: Tracked<BTreeMap<String, TenantDevModeState>>,
}

impl DevModeStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![part!(self.tenants, "developer_mode", self, |k, _| Some(k.clone())).readable()]
    }

    fn lock_tenants(&self) -> TrackedGuard<'_, BTreeMap<String, TenantDevModeState>> {
        self.tenants.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn server_clock(now_utc: i64) -> ClockSample {
        ClockSample {
            utc_secs: now_utc,
            mono_secs: u64::try_from(now_utc.max(0)).unwrap_or(0),
        }
    }

    fn sweep_expired(tenant: &mut TenantDevModeState, now_utc: i64) {
        let clock = Self::server_clock(now_utc);
        for rec in tenant.sessions.values_mut() {
            if rec.session.state != DevModeState::Off
                && let Some(ev) = rec.session.tick(clock)
            {
                rec.ended_at_utc = Some(now_utc);
                rec.end_reason = ev.end_reason;
            }
        }
    }

    /// Validates (via [`lint_developer_profile`]) and stores a developer profile for `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DevModeStoreError::ProfileLintFailed`] if any blocking lint error is found,
    /// or [`DevModeStoreError::InvalidField`] if `profile.id` or `profile.name` is blank.
    pub fn upsert_profile(
        &self,
        tenant_id: &str,
        profile: DeveloperProfile,
        now_utc: i64,
    ) -> Result<ProfileUpsertOutcome, DevModeStoreError> {
        if profile.id.trim().is_empty() || profile.name.trim().is_empty() {
            return Err(DevModeStoreError::InvalidField(
                "profile id and name must be non-empty".to_owned(),
            ));
        }
        let today = Timestamp(now_utc).date();
        let lint = lint_developer_profile(&profile, today);
        if !lint.is_publishable() {
            return Err(DevModeStoreError::ProfileLintFailed(lint));
        }
        let mut guard = self.lock_tenants();
        let tenant = guard.entry(tenant_id.to_owned()).or_default();
        tenant.profiles.insert(profile.id.clone(), profile.clone());
        Ok(ProfileUpsertOutcome { profile, lint })
    }

    /// Gets one stored developer profile for `tenant_id`.
    #[must_use]
    pub fn get_profile(&self, tenant_id: &str, profile_id: &str) -> Option<DeveloperProfile> {
        let guard = self.lock_tenants();
        guard
            .get(tenant_id)
            .and_then(|t| t.profiles.get(profile_id))
            .cloned()
    }

    /// Restores or removes a developer profile (used to roll back on audit failure).
    pub fn restore_profile(
        &self,
        tenant_id: &str,
        profile_id: &str,
        previous: Option<DeveloperProfile>,
    ) {
        let mut guard = self.lock_tenants();
        if let Some(tenant) = guard.get_mut(tenant_id) {
            match previous {
                Some(p) => {
                    tenant.profiles.insert(profile_id.to_owned(), p);
                }
                None => {
                    tenant.profiles.remove(profile_id);
                }
            }
        }
    }

    /// Gets one stored developer-mode session record for `tenant_id`.
    #[must_use]
    pub fn get_session(&self, tenant_id: &str, session_id: &str) -> Option<DevModeSessionRecord> {
        let guard = self.lock_tenants();
        guard
            .get(tenant_id)
            .and_then(|t| t.sessions.get(session_id))
            .cloned()
    }

    /// Restores a previously snapshotted session record (rollback on audit failure).
    pub fn restore_session(
        &self,
        tenant_id: &str,
        session_id: &str,
        previous: Option<DevModeSessionRecord>,
    ) {
        let mut guard = self.lock_tenants();
        if let Some(tenant) = guard.get_mut(tenant_id) {
            match previous {
                Some(rec) => {
                    tenant.sessions.insert(session_id.to_owned(), rec);
                }
                None => {
                    tenant.sessions.remove(session_id);
                }
            }
        }
    }

    /// Removes a newly created session record (rollback on audit failure).
    pub fn remove_session(&self, tenant_id: &str, session_id: &str) {
        self.restore_session(tenant_id, session_id, None);
    }

    /// Lists all developer profiles stored for `tenant_id`.
    #[must_use]
    pub fn list_profiles(&self, tenant_id: &str) -> Vec<DeveloperProfile> {
        let guard = self.lock_tenants();
        guard
            .get(tenant_id)
            .map(|t| t.profiles.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Requests (and activates if self-service/scheduled/always) a developer-mode session.
    ///
    /// # Errors
    ///
    /// Returns [`DevModeStoreError`] on missing profile, duplicate open session, hard
    /// device guard rejection, eligibility mismatch, risk check failure, or invalid input.
    pub fn request_session(
        &self,
        tenant_id: &str,
        session_id: String,
        input: DevModeRequestInput,
        now_utc: i64,
    ) -> Result<(DevModeSessionRecord, Vec<DevModeTransitionEvent>), DevModeStoreError> {
        self.request_session_by(tenant_id, session_id, None, None, input, now_utc)
    }

    /// Requests (and activates if self-service/scheduled/always) a developer-mode session,
    /// recording the server-authenticated requesting principal for separation of duties.
    ///
    /// # Errors
    ///
    /// Returns [`DevModeStoreError`] on missing profile, duplicate open session, hard
    /// device guard rejection, eligibility mismatch, risk check failure, or invalid input.
    pub fn request_session_by(
        &self,
        tenant_id: &str,
        session_id: String,
        requested_by_id: Option<String>,
        requested_by: Option<String>,
        mut input: DevModeRequestInput,
        now_utc: i64,
    ) -> Result<(DevModeSessionRecord, Vec<DevModeTransitionEvent>), DevModeStoreError> {
        if input.logon_session_id.trim().is_empty()
            || input.device.device_id.trim().is_empty()
            || input.user.user_sid.trim().is_empty()
        {
            return Err(DevModeStoreError::InvalidField(
                "device_id, user_sid, and logon_session_id must be non-empty".to_owned(),
            ));
        }
        normalize_forbidden_device_tags(&mut input.device.device_tags);

        let mut guard = self.lock_tenants();
        let tenant = guard.entry(tenant_id.to_owned()).or_default();
        Self::sweep_expired(tenant, now_utc);

        let profile = tenant
            .profiles
            .get(&input.profile_id)
            .ok_or_else(|| DevModeStoreError::ProfileNotFound(input.profile_id.clone()))?
            .clone();

        // Prevent duplicate open sessions for the same (device_id, user_sid, logon_session_id).
        if let Some(existing) = tenant.sessions.values().find(|rec| {
            rec.session.state != DevModeState::Off
                && rec.device_id == input.device.device_id
                && rec.user_sid.eq_ignore_ascii_case(&input.user.user_sid)
                && rec
                    .logon_session_id
                    .eq_ignore_ascii_case(&input.logon_session_id)
        }) {
            return Err(DevModeStoreError::ActiveSessionExists {
                session_id: existing.session_id.clone(),
            });
        }

        let clock = Self::server_clock(now_utc);
        let mut session = DevModeSession::new_off(
            &profile,
            input.user.user_sid.clone(),
            input.logon_session_id.clone(),
            clock,
        );
        let events = session.request(
            &profile,
            &input.device,
            &input.user,
            input.device_risk,
            ActivationRequest {
                session_id: session_id.clone(),
                justification: input.justification,
                mfa_verified: input.mfa_verified,
                ticket_ref: input.ticket_ref,
                requested_duration_secs: input.duration_secs,
            },
            clock,
        )?;

        let record = DevModeSessionRecord {
            tenant_id: tenant_id.to_owned(),
            session_id: session_id.clone(),
            profile_id: profile.id,
            device_id: input.device.device_id,
            hostname: input.device.hostname,
            user_sid: input.user.user_sid,
            username: input.user.username,
            logon_session_id: input.logon_session_id,
            requested_by_id,
            requested_by,
            session,
            requested_at_utc: now_utc,
            ended_at_utc: None,
            end_reason: None,
        };
        tenant.sessions.insert(session_id.clone(), record.clone());
        evict_excess_sessions(tenant, &session_id);
        Ok((record, events))
    }

    /// Approves a pending [`DevModeState::Requested`] session.
    ///
    /// # Errors
    ///
    /// Returns [`DevModeStoreError`] if the session does not exist, violates
    /// separation of duties, or cannot be approved.
    pub fn approve_session(
        &self,
        tenant_id: &str,
        session_id: &str,
        approver: String,
        duration_secs: Option<u64>,
        now_utc: i64,
    ) -> Result<(DevModeSessionRecord, DevModeTransitionEvent), DevModeStoreError> {
        self.approve_session_with_actor(
            tenant_id,
            session_id,
            None,
            approver,
            duration_secs,
            now_utc,
        )
    }

    /// Approves a pending [`DevModeState::Requested`] session, enforcing
    /// separation of duties against both the requesting principal and target user.
    ///
    /// # Errors
    ///
    /// Returns [`DevModeStoreError::SelfApprovalNotAllowed`] if the approver
    /// matches the requester or target developer, or [`DevModeStoreError`] on
    /// missing session or invalid transition.
    pub fn approve_session_with_actor(
        &self,
        tenant_id: &str,
        session_id: &str,
        approver_id: Option<&str>,
        approver: String,
        duration_secs: Option<u64>,
        now_utc: i64,
    ) -> Result<(DevModeSessionRecord, DevModeTransitionEvent), DevModeStoreError> {
        let approver_clean = approver.trim();
        if approver_clean.is_empty() {
            return Err(DevModeStoreError::InvalidField(
                "approver must be non-empty".to_owned(),
            ));
        }
        let mut guard = self.lock_tenants();
        let tenant = guard
            .get_mut(tenant_id)
            .ok_or_else(|| DevModeStoreError::SessionNotFound(session_id.to_owned()))?;
        Self::sweep_expired(tenant, now_utc);

        let profile_id = tenant
            .sessions
            .get(session_id)
            .ok_or_else(|| DevModeStoreError::SessionNotFound(session_id.to_owned()))?
            .profile_id
            .clone();
        let max_duration = tenant
            .profiles
            .get(&profile_id)
            .map_or(MAX_TENANT_DURATION_SECS, |p| p.dev_mode.max_duration_secs);

        let rec = tenant
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| DevModeStoreError::SessionNotFound(session_id.to_owned()))?;
        if Self::is_same_principal_or_target(rec, approver_id, approver_clean) {
            return Err(DevModeStoreError::SelfApprovalNotAllowed);
        }
        let ev = rec.session.approve(
            approver_clean.to_owned(),
            duration_secs,
            max_duration,
            Self::server_clock(now_utc),
        )?;
        Ok((rec.clone(), ev))
    }

    fn is_same_principal_or_target(
        rec: &DevModeSessionRecord,
        actor_id: Option<&str>,
        actor_username: &str,
    ) -> bool {
        let same_principal_id = actor_id
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .is_some_and(|a| {
                rec.requested_by_id
                    .as_deref()
                    .is_some_and(|r| r.trim().eq_ignore_ascii_case(a))
            });
        let same_requester = rec
            .requested_by
            .as_deref()
            .is_some_and(|r| r.trim().eq_ignore_ascii_case(actor_username));
        let same_target_user = !rec.username.trim().is_empty()
            && rec.username.trim().eq_ignore_ascii_case(actor_username);
        same_principal_id || same_requester || same_target_user
    }

    /// Renews an active or expiring developer-mode session with a fresh justification.
    ///
    /// Sessions governed by [`EntryMethod::Approval`] require calling
    /// [`Self::renew_session_with_actor`] so separation of duties is enforced.
    ///
    /// # Errors
    ///
    /// Returns [`DevModeStoreError`] if the session/profile is missing or renewal fails validation.
    pub fn renew_session(
        &self,
        tenant_id: &str,
        session_id: &str,
        risk: DeviceRiskLevel,
        req: RenewalRequest,
        now_utc: i64,
    ) -> Result<(DevModeSessionRecord, DevModeTransitionEvent), DevModeStoreError> {
        self.renew_session_with_actor(tenant_id, session_id, None, None, risk, req, now_utc)
    }

    /// Renews an active or expiring developer-mode session, enforcing separation
    /// of duties for [`EntryMethod::Approval`] profiles.
    ///
    /// # Errors
    ///
    /// Returns [`DevModeStoreError::SelfApprovalNotAllowed`] when the acting
    /// principal matches the requester or target developer on an approval-gated
    /// profile, or [`DevModeStoreError`] on missing session/profile or policy
    /// validation failure.
    #[allow(clippy::too_many_arguments)]
    pub fn renew_session_with_actor(
        &self,
        tenant_id: &str,
        session_id: &str,
        actor_id: Option<&str>,
        actor_username: Option<&str>,
        risk: DeviceRiskLevel,
        req: RenewalRequest,
        now_utc: i64,
    ) -> Result<(DevModeSessionRecord, DevModeTransitionEvent), DevModeStoreError> {
        let mut guard = self.lock_tenants();
        let tenant = guard
            .get_mut(tenant_id)
            .ok_or_else(|| DevModeStoreError::SessionNotFound(session_id.to_owned()))?;
        Self::sweep_expired(tenant, now_utc);

        let profile_id = tenant
            .sessions
            .get(session_id)
            .ok_or_else(|| DevModeStoreError::SessionNotFound(session_id.to_owned()))?
            .profile_id
            .clone();
        let profile = tenant
            .profiles
            .get(&profile_id)
            .ok_or_else(|| DevModeStoreError::ProfileNotFound(profile_id.clone()))?
            .clone();

        let rec = tenant
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| DevModeStoreError::SessionNotFound(session_id.to_owned()))?;
        let requires_approval = matches!(profile.dev_mode.entry, EntryMethod::Approval { .. })
            || matches!(rec.session.entry_method, EntryMethod::Approval { .. });
        let ev = if requires_approval {
            let Some(actor_clean) = actor_username.map(str::trim).filter(|a| !a.is_empty()) else {
                return Err(DevModeStoreError::Policy(DevModeError::ReapprovalRequired));
            };
            if Self::is_same_principal_or_target(rec, actor_id, actor_clean) {
                return Err(DevModeStoreError::SelfApprovalNotAllowed);
            }
            rec.session.renew_with_approver(
                &profile,
                risk,
                actor_clean.to_owned(),
                req,
                Self::server_clock(now_utc),
            )?
        } else {
            rec.session
                .renew(&profile, risk, req, Self::server_clock(now_utc))?
        };
        Ok((rec.clone(), ev))
    }

    /// Explicitly ends a developer-mode session.
    ///
    /// # Errors
    ///
    /// Returns [`DevModeStoreError`] if the session does not exist or is already `Off`.
    pub fn end_session(
        &self,
        tenant_id: &str,
        session_id: &str,
        reason: DevModeEndReason,
        actor: Option<String>,
        now_utc: i64,
    ) -> Result<(DevModeSessionRecord, DevModeTransitionEvent), DevModeStoreError> {
        let mut guard = self.lock_tenants();
        let tenant = guard
            .get_mut(tenant_id)
            .ok_or_else(|| DevModeStoreError::SessionNotFound(session_id.to_owned()))?;
        Self::sweep_expired(tenant, now_utc);

        let rec = tenant
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| DevModeStoreError::SessionNotFound(session_id.to_owned()))?;
        let ev = rec
            .session
            .end(reason, actor, Self::server_clock(now_utc))?;
        rec.ended_at_utc = Some(now_utc);
        rec.end_reason = Some(reason);
        Ok((rec.clone(), ev))
    }

    /// Suspends an active or expiring developer-mode session due to high/critical device risk.
    ///
    /// # Errors
    ///
    /// Returns [`DevModeStoreError`] if the session is missing, risk is below `High`,
    /// or the session is not in an active/expiring state.
    pub fn suspend_session(
        &self,
        tenant_id: &str,
        session_id: &str,
        risk: DeviceRiskLevel,
        now_utc: i64,
    ) -> Result<(DevModeSessionRecord, DevModeTransitionEvent), DevModeStoreError> {
        if !risk.is_high_or_above() {
            return Err(DevModeStoreError::InvalidField(
                "suspension requires risk level 'high' or 'critical'".to_owned(),
            ));
        }
        let mut guard = self.lock_tenants();
        let tenant = guard
            .get_mut(tenant_id)
            .ok_or_else(|| DevModeStoreError::SessionNotFound(session_id.to_owned()))?;
        Self::sweep_expired(tenant, now_utc);

        let rec = tenant
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| DevModeStoreError::SessionNotFound(session_id.to_owned()))?;
        let state_before = rec.session.state;
        let Some(ev) = rec
            .session
            .suspend_for_risk(risk, Self::server_clock(now_utc))
        else {
            return Err(DevModeStoreError::Policy(DevModeError::InvalidTransition {
                from: state_before,
                action: "suspend",
            }));
        };
        Ok((rec.clone(), ev))
    }

    /// Lists currently open (non-`Off`) developer-mode sessions for `tenant_id`.
    #[must_use]
    pub fn list_status(
        &self,
        tenant_id: &str,
        filter: &DevModeStatusFilter,
        now_utc: i64,
    ) -> Vec<SessionHistoryEntry> {
        let mut guard = self.lock_tenants();
        let Some(tenant) = guard.get_mut(tenant_id) else {
            return Vec::new();
        };
        Self::sweep_expired(tenant, now_utc);

        let mut items: Vec<SessionHistoryEntry> = tenant
            .sessions
            .values()
            .filter(|rec| rec.session.state != DevModeState::Off)
            .filter(|rec| {
                filter
                    .user_sid
                    .as_deref()
                    .is_none_or(|u| rec.user_sid.eq_ignore_ascii_case(u))
            })
            .filter(|rec| {
                filter
                    .device_id
                    .as_deref()
                    .is_none_or(|d| rec.device_id == d)
            })
            .filter(|rec| filter.state.is_none_or(|s| rec.session.state == s))
            .map(SessionHistoryEntry::from)
            .collect();
        items.sort_by(|a, b| {
            b.requested_at_utc
                .cmp(&a.requested_at_utc)
                .then_with(|| a.session_id.cmp(&b.session_id))
        });
        items
    }

    /// Lists historical (and active) developer-mode sessions for `tenant_id` filtered by
    /// user and/or device.
    #[must_use]
    pub fn list_history(
        &self,
        tenant_id: &str,
        filter: &DevModeHistoryFilter,
        now_utc: i64,
    ) -> Vec<SessionHistoryEntry> {
        let mut guard = self.lock_tenants();
        let Some(tenant) = guard.get_mut(tenant_id) else {
            return Vec::new();
        };
        Self::sweep_expired(tenant, now_utc);

        let limit = filter.limit.unwrap_or(100).clamp(1, 1000);
        let mut items: Vec<SessionHistoryEntry> = tenant
            .sessions
            .values()
            .filter(|rec| {
                filter
                    .user_sid
                    .as_deref()
                    .is_none_or(|u| rec.user_sid.eq_ignore_ascii_case(u))
            })
            .filter(|rec| {
                filter
                    .device_id
                    .as_deref()
                    .is_none_or(|d| rec.device_id == d)
            })
            .map(SessionHistoryEntry::from)
            .collect();
        items.sort_by(|a, b| {
            b.requested_at_utc
                .cmp(&a.requested_at_utc)
                .then_with(|| a.session_id.cmp(&b.session_id))
        });
        items.truncate(limit);
        items
    }

    /// Records one unsampled dev-allowance execution event, updating both top-binaries
    /// analytics and (when `session_id` matches an active session) that session's match count.
    ///
    /// # Errors
    ///
    /// Returns [`DevModeStoreError::InvalidField`] if required fields are blank.
    pub fn record_allow_event(
        &self,
        tenant_id: &str,
        input: DevAllowTelemetryInput,
        now_utc: i64,
    ) -> Result<TopBinarySummary, DevModeStoreError> {
        let sha256 = input.sha256.trim().to_ascii_lowercase();
        let binary_path = input.binary_path.trim().to_owned();
        if binary_path.is_empty()
            || sha256.is_empty()
            || input.profile_id.trim().is_empty()
            || input.device_id.trim().is_empty()
            || input.user_sid.trim().is_empty()
        {
            return Err(DevModeStoreError::InvalidField(
                "profile_id, device_id, user_sid, binary_path, and sha256 must be non-empty"
                    .to_owned(),
            ));
        }

        let seen_at = input.occurred_at_utc.unwrap_or(now_utc);
        let mut guard = self.lock_tenants();
        let tenant = guard.entry(tenant_id.to_owned()).or_default();

        if let Some(sid) = input.session_id.as_deref()
            && let Some(rec) = tenant.sessions.get_mut(sid)
        {
            rec.session.record_dev_match();
        }

        let key = (input.profile_id.clone(), sha256.clone());
        let user_upper = input.user_sid.to_ascii_uppercase();
        let summary = {
            let agg = tenant
                .binaries
                .entry(key.clone())
                .or_insert_with(|| BinaryAggregate {
                    binary_path: binary_path.clone(),
                    sha256: sha256.clone(),
                    publisher: input.publisher.clone(),
                    product: input.product.clone(),
                    profile_id: input.profile_id.clone(),
                    allow_count: 0,
                    users: BTreeSet::new(),
                    devices: BTreeSet::new(),
                    last_seen_utc: seen_at,
                });
            agg.allow_count = agg.allow_count.saturating_add(1);
            if agg.users.len() < MAX_BINARY_DISTINCT_SETS {
                agg.users.insert(user_upper);
            }
            if agg.devices.len() < MAX_BINARY_DISTINCT_SETS {
                agg.devices.insert(input.device_id);
            }
            agg.last_seen_utc = agg.last_seen_utc.max(seen_at);
            if agg.publisher.is_none() && input.publisher.is_some() {
                agg.publisher = input.publisher;
            }
            if agg.product.is_none() && input.product.is_some() {
                agg.product = input.product;
            }
            TopBinarySummary {
                binary_path: agg.binary_path.clone(),
                sha256: agg.sha256.clone(),
                publisher: agg.publisher.clone(),
                product: agg.product.clone(),
                profile_id: agg.profile_id.clone(),
                allow_count: agg.allow_count,
                distinct_users: agg.users.len(),
                distinct_devices: agg.devices.len(),
                last_seen_utc: agg.last_seen_utc,
            }
        };
        evict_excess_binaries(tenant, &key);

        Ok(summary)
    }

    /// Returns the top binaries allowed by developer allowances for `tenant_id`,
    /// ordered by descending `allow_count`.
    #[must_use]
    pub fn top_binaries(
        &self,
        tenant_id: &str,
        profile_id: Option<&str>,
        limit: usize,
    ) -> Vec<TopBinarySummary> {
        let guard = self.lock_tenants();
        let Some(tenant) = guard.get(tenant_id) else {
            return Vec::new();
        };
        let cap = limit.clamp(1, 500);
        let mut items: Vec<TopBinarySummary> = tenant
            .binaries
            .values()
            .filter(|agg| profile_id.is_none_or(|p| agg.profile_id == p))
            .map(|agg| TopBinarySummary {
                binary_path: agg.binary_path.clone(),
                sha256: agg.sha256.clone(),
                publisher: agg.publisher.clone(),
                product: agg.product.clone(),
                profile_id: agg.profile_id.clone(),
                allow_count: agg.allow_count,
                distinct_users: agg.users.len(),
                distinct_devices: agg.devices.len(),
                last_seen_utc: agg.last_seen_utc,
            })
            .collect();
        items.sort_by(|a, b| {
            b.allow_count
                .cmp(&a.allow_count)
                .then_with(|| b.last_seen_utc.cmp(&a.last_seen_utc))
                .then_with(|| a.sha256.cmp(&b.sha256))
        });
        items.truncate(cap);
        items
    }
}
