//! Server-side break-glass unlock management (#222):
//!
//! - **Mechanism A (Signed unlock tokens)**: issuance (`agent.unlock.issue`),
//!   mandatory reason, optional ticket requirement, optional four-eyes dual
//!   approval (`agent.unlock.approve`) for high-risk operations such as
//!   `uninstall`, revocation with check-in delivery tracking
//!   (`revoked_pending_checkin` → `revoked`), redemption recording, and usage
//!   reporting.
//! - **Mechanism B (Per-group stop/uninstall codes)**: stored **only** as
//!   salted [`SecretCodeHash`] digests (plaintext is never stored or escrowed);
//!   API views always return [`REDACTED_CODE`] (`"***redacted***"`), and
//!   callers holding `agent.stopcode.read` receive hash metadata only (never
//!   plaintext) with audit logging.
//! - **Mechanism C (Per-device offline daily codes)**: 256-bit [`DeviceSecret`]
//!   escrowed per device via [`EncryptedField`] and derived on demand under
//!   `agent.unlock.dailycode.view` with mandatory reason and audit trail.
//! - **HTTP routes**: `/api/v1/devices/{id}/unlock-tokens`,
//!   `/api/v1/unlock-tokens/{id}/approve`, `/api/v1/unlock-tokens/{id}`,
//!   `/api/v1/unlock-tokens`, `/api/v1/unlock-usage`,
//!   `/api/v1/groups/{id}/stop-code`, and `/api/v1/devices/{id}/daily-code`,
//!   authenticated via [`TokenStore`] (`Authorization: Bearer ...`) with
//!   per-operation scope enforcement and RFC 9457 [`Problem`] responses.

#![forbid(unsafe_code)]

mod persistence;
use persistence::RecoveryStore;

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::sync::{Arc, Mutex, MutexGuard};

use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use palisade_proto::events::{HostId, TenantId, Timestamp, Uuid7};
use palisade_proto::pki::daily_code::{DailyCode, DeviceSecret, MAX_TOLERANCE_DAYS, UtcDay};
use palisade_proto::pki::qr::QrCode;
use palisade_proto::pki::secret_code::{
    Argon2Params, HASH_LEN, HashAlgorithm, REDACTED_CODE, SALT_LEN, SCHEME_ARGON2ID,
    SCHEME_PBKDF2_SHA256, SecretCodeError, SecretCodeHash, VerifyOutcome, validate_secret,
};
use palisade_proto::pki::unlock::recovery::{self, RecoveryRelease, RecoveryScope};
use palisade_proto::pki::unlock::{
    Claims, ClaimsError, DEFAULT_LIFETIME, MAX_LIFETIME, MAX_REASON, MAX_TICKET, Operation,
    Operations, ReleaseClaims, ReleaseCommand, UnlockToken, random_nonce,
};
use palisade_proto::pki::{Clock, Kid, Signer};
use palisade_proto::secrets::envelope::{EncryptedField, KekProvider, RowContext};
use palisade_proto::update::{AgentVersion, Arch};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::problem::Problem;
use crate::secret::{REDACTED, Secret};
use crate::token::{TokenStore, VerifiedToken, VerifyRejection};

/// Scope required to issue break-glass unlock tokens.
pub const PERM_UNLOCK_ISSUE: &str = "agent.unlock.issue";
/// Scope required to provide second-admin approval for dual-approval tokens.
pub const PERM_UNLOCK_APPROVE: &str = "agent.unlock.approve";
/// Scope required to revoke unlock tokens.
pub const PERM_UNLOCK_REVOKE: &str = "agent.unlock.revoke";
/// Scope required to list unlock tokens, redacted stop-code metadata, and usage
/// audit reports.
pub const PERM_UNLOCK_AUDIT: &str = "agent.unlock.audit";
/// Scope required to read per-group stop-code hash metadata (never plaintext).
pub const PERM_STOPCODE_READ: &str = "agent.stopcode.read";
/// Scope required to set or rotate a per-group stop/uninstall code.
pub const PERM_STOPCODE_WRITE: &str = "agent.stopcode.write";
/// Scope required to view a device's offline daily break-glass code.
pub const PERM_DAILYCODE_VIEW: &str = "agent.unlock.dailycode.view";

const TABLE_DEVICE_DAILY_SECRET: &str = "device_daily_secret";
const COL_DEVICE_DAILY_SECRET: &str = "secret";
/// Maximum concurrent 64 MiB Argon2id stop-code hash/verify tasks per
/// [`UnlockService`], matching [`crate::mgmt::auth`].
const MAX_CONCURRENT_STOP_CODE_HASHES: usize = 8;
/// Maximum pending dual-approval device release requests retained per tenant.
const MAX_PENDING_RELEASE_REQUESTS_PER_TENANT: usize = 1024;

/// Tenant policy governing break-glass unlock issuance (#222).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnlockPolicy {
    /// Default token lifetime in seconds when caller omits `lifetime_secs`
    /// (defaults to 4 hours).
    pub default_lifetime_secs: u64,
    /// Maximum token lifetime in seconds (capped at 30 days).
    pub max_lifetime_secs: u64,
    /// Whether every unlock token issuance and daily-code view must carry a
    /// non-empty change/incident ticket reference.
    pub require_ticket: bool,
    /// Operations that require four-eyes dual approval by a second
    /// administrator before the token is signed and released. `None` disables
    /// dual approval.
    pub dual_approval_ops: Option<Operations>,
    /// Argon2id parameters used when hashing per-group stop codes (#227).
    /// Defaults to `m=64 MiB, t=3, p=1`.
    pub stop_code_argon2: Argon2Params,
}

impl Default for UnlockPolicy {
    fn default() -> Self {
        Self {
            default_lifetime_secs: DEFAULT_LIFETIME.as_secs(),
            max_lifetime_secs: MAX_LIFETIME.as_secs(),
            require_ticket: false,
            dual_approval_ops: None,
            stop_code_argon2: Argon2Params::DEFAULT,
        }
    }
}

impl UnlockPolicy {
    /// Whether any operation in `ops` requires four-eyes approval.
    #[must_use]
    pub const fn requires_dual_approval(&self, ops: Operations) -> bool {
        match self.dual_approval_ops {
            Some(required) => (ops.bits() & required.bits()) != 0,
            None => false,
        }
    }

    const fn requires_uninstall_dual_approval(&self) -> bool {
        match self.dual_approval_ops {
            Some(required) => required.contains(Operation::Uninstall),
            None => false,
        }
    }
}

/// Lifecycle state of an issued or pending unlock token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenStatus {
    /// Waiting for second-admin approval (four-eyes); not yet signed.
    PendingApproval,
    /// Signed and valid until `expires` unless revoked or used.
    Active,
    /// Redeemed on the target device.
    Used,
    /// Past its `expires` timestamp without being used or revoked.
    Expired,
    /// Revoked on the server; waiting for the device to check in and confirm.
    RevokedPendingCheckin,
    /// Revocation acknowledged by the device (or cancelled while pending
    /// approval).
    Revoked,
}

fn delivery_context(tenant_id: TenantId, row_id: &str) -> RowContext<'_> {
    RowContext {
        tenant_id,
        table: "unlock_token",
        column: "recovery_grant",
        row_id,
    }
}

/// Stored metadata for one break-glass unlock token (never holds the signed
/// token text).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlockTokenRecord {
    /// Unique record identifier.
    pub id: Uuid7,
    /// Owning tenant.
    pub tenant: TenantId,
    /// Target device.
    pub device: HostId,
    /// Signing key ID used (or to be used on approval).
    #[serde(with = "persistence::kid")]
    pub kid: Kid,
    /// Permitted operations.
    #[serde(with = "persistence::operations")]
    pub ops: Operations,
    /// Exact approved transaction and releases for a v2 recovery approval.
    pub recovery: Option<RecoveryScope>,
    // Only v2 approvals have a device-deliverable copy. Encrypted atomically
    // with activation, and never included in metadata or audit responses.
    #[serde(skip)]
    delivery: Option<EncryptedField>,
    /// Random 128-bit replay nonce embedded in the token.
    pub nonce: [u8; 16],
    /// Issuing administrator ID.
    pub issuer: Uuid7,
    /// Second administrator who approved a dual-approval token, if any.
    pub approver: Option<Uuid7>,
    /// Mandatory justification.
    pub reason: String,
    /// Optional change or incident ticket.
    pub ticket: Option<String>,
    /// Whether the token is single-use.
    pub single_use: bool,
    /// Start of validity window.
    pub not_before: Timestamp,
    /// End of validity window.
    pub expires: Timestamp,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Approval timestamp, if dual-approved.
    pub approved_at: Option<Timestamp>,
    /// Revocation request timestamp, if revoked.
    pub revoked_at: Option<Timestamp>,
    /// Administrator who revoked it, if revoked.
    pub revoked_by: Option<Uuid7>,
    /// Redemption timestamp reported by the agent, if used.
    pub used_at: Option<Timestamp>,
    /// Current lifecycle status.
    pub status: TokenStatus,
}

impl UnlockTokenRecord {
    fn device_audit(&self, action: UnlockAuditAction, now: Timestamp) -> UnlockAuditEntry {
        let used = action == UnlockAuditAction::TokenUsed;
        UnlockAuditEntry {
            at: now.to_string(),
            tenant: self.tenant.0.to_string(),
            actor: self.device.0.to_string(),
            action,
            device: Some(self.device.0.to_string()),
            group_id: None,
            token_id: Some(self.id.to_string()),
            recovery: self.recovery,
            ops: if used {
                ops_labels(self.ops)
            } else {
                Vec::new()
            },
            reason: used.then(|| self.reason.clone()),
            ticket: if used { self.ticket.clone() } else { None },
        }
    }

    /// Effective status at `now` (treats an `Active` token — or a reusable
    /// `Used` token — whose `expires` has passed as [`TokenStatus::Expired`]).
    #[must_use]
    pub const fn effective_status(&self, now: Timestamp) -> TokenStatus {
        let can_expire = matches!(self.status, TokenStatus::Active)
            || (matches!(self.status, TokenStatus::Used) && !self.single_use);
        if can_expire && now.unix_micros() >= self.expires.unix_micros() {
            TokenStatus::Expired
        } else {
            self.status
        }
    }
}

/// Returned once when a token is signed and released. `Debug` never prints the
/// token string.
pub struct IssuedUnlockToken {
    /// Stored non-secret metadata.
    pub record: UnlockTokenRecord,
    /// Crockford-base32 signed unlock token, returned once and wiped on drop.
    pub token: Secret<String>,
}

impl fmt::Debug for IssuedUnlockToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedUnlockToken")
            .field("record", &self.record)
            .field("token", &REDACTED)
            .finish()
    }
}

/// Outcome of [`UnlockService::issue_token`].
#[derive(Debug)]
pub enum IssueOutcome {
    /// Signed immediately and ready to hand to the operator.
    Issued(IssuedUnlockToken),
    /// Held pending second-admin approval (four-eyes). No signed token exists
    /// yet.
    PendingApproval(UnlockTokenRecord),
}

/// Parameters for issuing an unlock token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssueTokenRequest {
    /// Owning tenant.
    pub tenant: TenantId,
    /// Target device.
    pub device: HostId,
    /// Issuing administrator ID.
    pub issuer: Uuid7,
    /// Requested operations.
    pub ops: Operations,
    /// Mandatory justification (1..=128 bytes, no control chars).
    pub reason: String,
    /// Optional ticket reference (mandatory if tenant policy requires it).
    pub ticket: Option<String>,
    /// Requested lifetime in seconds (`None` uses policy default).
    pub lifetime_secs: Option<u64>,
    /// Whether the token is single-use (`false` allowed only for
    /// `diagnostics`-only tokens).
    pub single_use: bool,
}

/// Stored per-group stop/uninstall code (#222 mechanism B). Plaintext is never
/// stored or escrowed; only the salted Argon2id hash is kept.
#[derive(Clone, Debug)]
pub struct GroupStopCodeRecord {
    /// Owning tenant.
    pub tenant: TenantId,
    /// Target device group ID.
    pub group_id: Uuid7,
    /// Salted hash pushed to agents in policy (plaintext never stored).
    pub hash: SecretCodeHash,
    /// Monotonically increasing rotation counter (starts at 1).
    pub version: u64,
    /// Timestamp of last rotation.
    pub rotated_at: Timestamp,
    /// Administrator who set or rotated the code.
    pub rotated_by: Uuid7,
}

/// Non-secret metadata for a per-group stop code (returns `"***redacted***"`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GroupStopCodeSummary {
    /// Target group ID.
    pub group_id: String,
    /// Always [`REDACTED_CODE`] (`"***redacted***"`).
    pub code: &'static str,
    /// Rotation version.
    pub version: u64,
    /// Timestamp of last rotation (RFC 3339).
    pub rotated_at: String,
    /// Administrator who last rotated the code.
    pub rotated_by: String,
}

/// Non-secret hash parameter metadata returned to callers holding
/// `agent.stopcode.read` (#222 mechanism B). Never contains plaintext or raw
/// salt/digest bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct StopCodeHashMetadata {
    /// Hashing algorithm identifier (`argon2id` or `pal-pbkdf2-sha256`).
    pub algorithm: &'static str,
    /// Argon2id memory cost in KiB, when Argon2id is used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_kib: Option<u32>,
    /// Iteration / time-cost parameter.
    pub iterations: u32,
    /// Argon2id parallelism parameter, when Argon2id is used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parallelism: Option<u32>,
    /// Salt length in bytes.
    pub salt_len_bytes: usize,
    /// Derived digest length in bytes.
    pub digest_len_bytes: usize,
}

impl StopCodeHashMetadata {
    fn from_hash(hash: &SecretCodeHash) -> Self {
        match hash.algorithm() {
            HashAlgorithm::Argon2id(p) => Self {
                algorithm: SCHEME_ARGON2ID,
                memory_kib: Some(p.memory_kib),
                iterations: p.iterations,
                parallelism: Some(p.parallelism),
                salt_len_bytes: SALT_LEN,
                digest_len_bytes: HASH_LEN,
            },
            HashAlgorithm::Pbkdf2Sha256 { iterations } => Self {
                algorithm: SCHEME_PBKDF2_SHA256,
                memory_kib: None,
                iterations,
                parallelism: None,
                salt_len_bytes: SALT_LEN,
                digest_len_bytes: HASH_LEN,
            },
        }
    }
}

/// Detailed non-secret stop-code metadata returned to `agent.stopcode.read`
/// callers (#222). Always keeps `code` redacted; plaintext is never stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GroupStopCodeDetail {
    /// Target group ID.
    pub group_id: String,
    /// Always [`REDACTED_CODE`] (`"***redacted***"`).
    pub code: &'static str,
    /// Rotation version.
    pub version: u64,
    /// Timestamp of last rotation (RFC 3339).
    pub rotated_at: String,
    /// Administrator who last rotated the code.
    pub rotated_by: String,
    /// Non-secret hashing algorithm and cost parameters.
    pub hash_metadata: StopCodeHashMetadata,
}

/// Action recorded in the immutable unlock audit trail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnlockAuditAction {
    /// Unlock token requested and held for four-eyes approval.
    TokenApprovalRequested,
    /// Unlock token signed and issued immediately.
    TokenIssued,
    /// Second admin approved and released a dual-approval token.
    TokenApproved,
    /// Self-approval attempt rejected.
    TokenSelfApprovalDenied,
    /// Token revocation requested (`revoked_pending_checkin` or `revoked`).
    TokenRevoked,
    /// Device check-in confirmed token revocation.
    TokenRevocationConfirmed,
    /// Device reported token redemption.
    TokenUsed,
    /// Per-group stop/uninstall code set or rotated.
    StopCodeRotated,
    /// Escrowed per-group stop/uninstall code revealed.
    StopCodeViewed,
    /// Per-device offline daily-code secret provisioned/rotated.
    DailySecretEnrolled,
    /// Per-device offline daily code derived and viewed.
    DailyCodeViewed,
    /// Administrator requested a remote CLI lockout reset for a device (#222 D).
    CliLockoutResetRequested,
    /// Device check-in confirmed a remote CLI lockout reset (#222 D).
    CliLockoutResetConfirmed,
    /// Administrator issued a signed device-release command for unmanaged
    /// uninstall (#222 `uninstall.allow_without_token_when_unmanaged`).
    DeviceReleaseIssued,
    /// Device check-in confirmed applying a signed release command (#222).
    DeviceReleaseConfirmed,
}

/// Returned once when a signed device release command is issued (#222).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedReleaseCommand {
    /// Random 128-bit nonce embedded in the signed release command.
    pub nonce: [u8; 16],
    /// When the release command was issued.
    pub issued_at: Timestamp,
    /// When the release command expires.
    pub expires: Timestamp,
    /// Crockford-base32 text representation for offline delivery.
    pub command_text: String,
    /// Canonical binary bytes queued for check-in delivery.
    pub command_bytes: Vec<u8>,
}

/// Stored metadata for a device release request awaiting four-eyes approval (#222).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingReleaseRecord {
    /// Unique release request identifier.
    pub id: Uuid7,
    /// Owning tenant.
    pub tenant: TenantId,
    /// Target device.
    pub device: HostId,
    /// Requesting administrator ID.
    pub issuer: Uuid7,
    /// Second administrator who approved the release, if approved.
    pub approver: Option<Uuid7>,
    /// Mandatory justification.
    pub reason: String,
    /// Optional change or incident ticket.
    pub ticket: Option<String>,
    /// Requested release command validity duration in seconds.
    pub lifetime_secs: u64,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Approval timestamp, if dual-approved.
    pub approved_at: Option<Timestamp>,
    /// Current lifecycle status (`pending_approval` or `active`).
    pub status: TokenStatus,
}

/// Outcome of [`UnlockService::request_release_command`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReleaseOutcome {
    /// Signed immediately and queued for check-in delivery.
    Issued(IssuedReleaseCommand),
    /// Held pending second-admin approval (four-eyes). No signed release
    /// command exists or is queued yet.
    PendingApproval(PendingReleaseRecord),
}

/// One immutable audit entry for break-glass unlock operations (#222).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlockAuditEntry {
    /// When the action occurred (RFC 3339).
    pub at: String,
    /// Owning tenant.
    pub tenant: String,
    /// Acting administrator (or device ID for check-in confirmation).
    pub actor: String,
    /// What happened.
    pub action: UnlockAuditAction,
    /// Target device ID, if applicable.
    pub device: Option<String>,
    /// Target group ID, if applicable.
    pub group_id: Option<String>,
    /// Token record ID, if applicable.
    pub token_id: Option<String>,
    /// Operations involved, if applicable.
    pub ops: Vec<String>,
    /// Exact recovery scope for token lifecycle events, when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery: Option<RecoveryScope>,
    /// Reason provided by the actor, if any.
    pub reason: Option<String>,
    /// Ticket reference provided by the actor, if any.
    pub ticket: Option<String>,
}

/// Aggregate unlock usage and audit report (`GET /api/v1/unlock-usage`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UnlockUsageReport {
    /// Tokens currently pending dual approval.
    pub pending_approval: usize,
    /// Currently active tokens.
    pub active: usize,
    /// Redeemed tokens.
    pub used: usize,
    /// Expired tokens.
    pub expired: usize,
    /// Revoked tokens (both pending check-in and confirmed).
    pub revoked: usize,
    /// Number of daily-code views audited.
    pub daily_code_views: usize,
    /// Number of group stop-code reveals audited.
    pub stop_code_views: usize,
    /// Full audit trail for the tenant, oldest first.
    pub audit_log: Vec<UnlockAuditEntry>,
}

/// Errors returned by [`UnlockService`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnlockError {
    /// Invalid request parameter or claims rule violation.
    InvalidRequest(String),
    /// Ticket reference is required by tenant policy.
    TicketRequired,
    /// Requested token, device secret, or group stop code does not exist in
    /// this tenant.
    NotFound(&'static str),
    /// Operation is invalid in the current token state (for example approving
    /// a token that is not pending approval).
    InvalidState(&'static str),
    /// The issuer cannot approve their own dual-approval unlock request.
    SelfApprovalForbidden,
    /// Signing, hashing, or envelope-encryption failure.
    Crypto(String),
    /// Break-glass storage is unavailable or its configuration is incomplete.
    Storage,
}

impl fmt::Display for UnlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(msg) => f.write_str(msg),
            Self::TicketRequired => f.write_str("a ticket reference is required by policy"),
            Self::NotFound(what) => write!(f, "{what} not found"),
            Self::InvalidState(msg) => f.write_str(msg),
            Self::SelfApprovalForbidden => {
                f.write_str("dual approval requires a different administrator than the issuer")
            }
            Self::Storage => f.write_str("unlock storage unavailable"),
            Self::Crypto(msg) => write!(f, "cryptographic failure: {msg}"),
        }
    }
}

impl std::error::Error for UnlockError {}

/// Callback producing the self-approval denial audit entry for a pending
/// device release request.
pub type ReleaseDenialAuditFn<'a> = &'a (dyn Fn(&PendingReleaseRecord) -> UnlockAuditEntry + Sync);

/// Callback signing a pending device release request and producing its
/// issuance audit entry.
pub type ReleaseIssueFn<'a> = &'a (
        dyn Fn(
    &PendingReleaseRecord,
) -> Result<(IssuedReleaseCommand, UnlockAuditEntry), UnlockError>
            + Sync
    );

/// Storage seam for unlock token records, group stop codes, escrowed device
/// daily-code secrets, and audit logs.
pub trait UnlockStore: Send + Sync + fmt::Debug {
    /// Stores a new token record.
    fn insert_token(&self, record: UnlockTokenRecord);
    /// Looks up a token record belonging to `tenant`.
    fn get_token(&self, tenant: TenantId, id: Uuid7) -> Option<UnlockTokenRecord>;
    /// Conditionally updates an existing token record belonging to `tenant`
    /// only if its stored status still equals `expected_status`. Returns
    /// `true` if the transition was committed.
    fn compare_and_update_token(
        &self,
        expected_status: TokenStatus,
        record: UnlockTokenRecord,
    ) -> bool;
    /// Lists all token records belonging to `tenant`, optionally filtered to
    /// `device`.
    fn list_tokens(&self, tenant: TenantId, device: Option<HostId>) -> Vec<UnlockTokenRecord>;
    /// Returns the nonces of tokens in [`TokenStatus::RevokedPendingCheckin`]
    /// for `(tenant, device)`.
    fn pending_revocations(&self, tenant: TenantId, device: HostId) -> Vec<[u8; 16]>;
    /// Marks any `RevokedPendingCheckin` tokens for `(tenant, device)` whose
    /// nonce is in `nonces` as [`TokenStatus::Revoked`]. Returns the IDs
    /// confirmed.
    fn confirm_revocations(
        &self,
        tenant: TenantId,
        device: HostId,
        nonces: &[[u8; 16]],
    ) -> Vec<Uuid7>;
    /// Records redemption of the token matching `(tenant, device, nonce)` at
    /// `used_at`.
    ///
    /// - Single-use tokens already recorded as used are a no-op (`None`).
    /// - Revoked tokens (`RevokedPendingCheckin` / `Revoked`) keep their
    ///   revocation status so pending revocations stay queued for check-in.
    /// - Reusable (`!single_use`) tokens record `used_at` while remaining
    ///   `Active` (and revocable) until expiry.
    fn mark_used(
        &self,
        tenant: TenantId,
        device: HostId,
        nonce: &[u8; 16],
        used_at: Timestamp,
    ) -> Option<UnlockTokenRecord>;
    /// Atomically stores a rotated group stop code record, assigning
    /// `version = prev.version + 1` (or `1` on first insert) under the same
    /// lock/transaction as the write, and returns the stored record.
    fn rotate_group_stop_code(&self, record: GroupStopCodeRecord) -> GroupStopCodeRecord;
    /// Looks up a group stop code record for `(tenant, group_id)`.
    fn get_group_stop_code(&self, tenant: TenantId, group_id: Uuid7)
    -> Option<GroupStopCodeRecord>;
    /// Atomically replaces the stored hash for `(tenant, group_id)` if its
    /// version still equals `expected_version` (transparent Argon2id re-hash
    /// on verification, #227). Returns `true` if updated.
    fn upgrade_group_stop_code_hash(
        &self,
        tenant: TenantId,
        group_id: Uuid7,
        expected_version: u64,
        upgraded: SecretCodeHash,
    ) -> bool;
    /// Stores or replaces an escrowed device daily-code secret.
    fn put_device_secret(&self, tenant: TenantId, device: HostId, sealed: EncryptedField);
    /// Looks up an escrowed device daily-code secret.
    fn get_device_secret(&self, tenant: TenantId, device: HostId) -> Option<EncryptedField>;
    /// Appends an immutable audit entry.
    fn append_audit(&self, entry: UnlockAuditEntry);
    /// Lists all audit entries for `tenant`, oldest first.
    fn list_audit(&self, tenant: TenantId) -> Vec<UnlockAuditEntry>;
    /// Queues a remote CLI lockout reset ID for delivery on the device's next
    /// check-in (#222 mechanism D).
    fn set_pending_cli_lockout_reset(&self, tenant: TenantId, device: HostId, reset_id: Uuid7);
    /// Returns the pending remote CLI lockout reset ID for `(tenant, device)`.
    fn pending_cli_lockout_reset(&self, tenant: TenantId, device: HostId) -> Option<Uuid7>;
    /// Clears the pending CLI lockout reset if it matches `reset_id`.
    fn confirm_cli_lockout_reset(&self, tenant: TenantId, device: HostId, reset_id: Uuid7) -> bool;
    /// Queues a signed device release command for delivery on the device's next
    /// check-in (#222 `uninstall.allow_without_token_when_unmanaged`).
    fn set_pending_release(
        &self,
        tenant: TenantId,
        device: HostId,
        nonce: [u8; 16],
        encoded: Vec<u8>,
    );
    /// Returns the pending signed release command `(nonce, encoded_bytes)` for
    /// `(tenant, device)`.
    fn pending_release(&self, tenant: TenantId, device: HostId) -> Option<([u8; 16], Vec<u8>)>;
    /// Clears the pending signed release command if its nonce matches `nonce`.
    fn confirm_release(&self, tenant: TenantId, device: HostId, nonce: &[u8; 16]) -> bool;
    /// Atomically persists a four-eyes pending release request, enforcing
    /// `max_per_tenant` pending requests and recording `audit` (#222).
    ///
    /// # Errors
    ///
    /// [`UnlockError::InvalidState`] when `max_per_tenant` is reached.
    fn insert_pending_release_request(
        &self,
        record: PendingReleaseRecord,
        max_per_tenant: usize,
        audit: UnlockAuditEntry,
    ) -> Result<(), UnlockError>;
    /// Looks up a four-eyes pending release request belonging to `tenant`.
    fn get_pending_release_request(
        &self,
        tenant: TenantId,
        release_id: Uuid7,
    ) -> Option<PendingReleaseRecord>;
    /// Atomically approves a four-eyes pending release request, enforcing
    /// distinct second-admin approval, queueing the signed release command, and
    /// recording the issuance or self-approval-denial audit entry (#222).
    ///
    /// # Errors
    ///
    /// [`UnlockError::NotFound`], [`UnlockError::InvalidState`],
    /// [`UnlockError::SelfApprovalForbidden`], [`UnlockError::Crypto`], or
    /// [`UnlockError::Storage`].
    #[allow(clippy::too_many_arguments)]
    fn approve_pending_release_request(
        &self,
        tenant: TenantId,
        release_id: Uuid7,
        approver: Uuid7,
        now: Timestamp,
        denial_audit: ReleaseDenialAuditFn<'_>,
        issue: ReleaseIssueFn<'_>,
    ) -> Result<IssuedReleaseCommand, UnlockError>;
}

#[derive(Default, Debug)]
struct MemoryUnlockState {
    tokens: BTreeMap<Uuid7, UnlockTokenRecord>,
    group_stop_codes: BTreeMap<(TenantId, Uuid7), GroupStopCodeRecord>,
    device_secrets: BTreeMap<(TenantId, HostId), EncryptedField>,
    cli_lockout_resets: BTreeMap<(TenantId, HostId), Uuid7>,
    pending_releases: BTreeMap<(TenantId, HostId), ([u8; 16], Vec<u8>)>,
    pending_release_requests: BTreeMap<Uuid7, PendingReleaseRecord>,
    audit: Vec<UnlockAuditEntry>,
}

/// In-memory [`UnlockStore`] for development and tests.
#[derive(Debug, Default)]
pub struct MemoryUnlockStore(Mutex<MemoryUnlockState>);

impl MemoryUnlockStore {
    fn lock(&self) -> MutexGuard<'_, MemoryUnlockState> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl UnlockStore for MemoryUnlockStore {
    fn insert_token(&self, record: UnlockTokenRecord) {
        self.lock().tokens.insert(record.id, record);
    }

    fn get_token(&self, tenant: TenantId, id: Uuid7) -> Option<UnlockTokenRecord> {
        self.lock()
            .tokens
            .get(&id)
            .filter(|r| r.tenant == tenant)
            .cloned()
    }

    fn compare_and_update_token(
        &self,
        expected_status: TokenStatus,
        record: UnlockTokenRecord,
    ) -> bool {
        let mut guard = self.lock();
        if let Some(existing) = guard.tokens.get_mut(&record.id)
            && existing.tenant == record.tenant
            && existing.status == expected_status
        {
            *existing = record;
            return true;
        }
        false
    }

    fn list_tokens(&self, tenant: TenantId, device: Option<HostId>) -> Vec<UnlockTokenRecord> {
        self.lock()
            .tokens
            .values()
            .filter(|r| r.tenant == tenant && device.is_none_or(|d| r.device == d))
            .cloned()
            .collect()
    }

    fn pending_revocations(&self, tenant: TenantId, device: HostId) -> Vec<[u8; 16]> {
        self.lock()
            .tokens
            .values()
            .filter(|r| {
                r.tenant == tenant
                    && r.device == device
                    && r.status == TokenStatus::RevokedPendingCheckin
            })
            .map(|r| r.nonce)
            .collect()
    }

    fn confirm_revocations(
        &self,
        tenant: TenantId,
        device: HostId,
        nonces: &[[u8; 16]],
    ) -> Vec<Uuid7> {
        let mut confirmed = Vec::new();
        let mut guard = self.lock();
        for rec in guard.tokens.values_mut() {
            if rec.tenant == tenant
                && rec.device == device
                && rec.status == TokenStatus::RevokedPendingCheckin
                && nonces.contains(&rec.nonce)
            {
                rec.status = TokenStatus::Revoked;
                confirmed.push(rec.id);
            }
        }
        confirmed
    }

    fn mark_used(
        &self,
        tenant: TenantId,
        device: HostId,
        nonce: &[u8; 16],
        used_at: Timestamp,
    ) -> Option<UnlockTokenRecord> {
        let mut guard = self.lock();
        for rec in guard.tokens.values_mut() {
            if rec.tenant == tenant && rec.device == device && &rec.nonce == nonce {
                if rec.single_use && rec.used_at.is_some() {
                    return None;
                }
                rec.used_at = Some(used_at);
                if rec.single_use
                    && !matches!(
                        rec.status,
                        TokenStatus::RevokedPendingCheckin | TokenStatus::Revoked
                    )
                {
                    rec.status = TokenStatus::Used;
                    rec.delivery = None;
                }
                return Some(rec.clone());
            }
        }
        None
    }

    fn rotate_group_stop_code(&self, mut record: GroupStopCodeRecord) -> GroupStopCodeRecord {
        let mut guard = self.lock();
        let key = (record.tenant, record.group_id);
        let next_version = guard
            .group_stop_codes
            .get(&key)
            .map_or(1, |prev| prev.version.saturating_add(1));
        record.version = next_version;
        guard.group_stop_codes.insert(key, record.clone());
        record
    }

    fn get_group_stop_code(
        &self,
        tenant: TenantId,
        group_id: Uuid7,
    ) -> Option<GroupStopCodeRecord> {
        self.lock()
            .group_stop_codes
            .get(&(tenant, group_id))
            .cloned()
    }

    fn upgrade_group_stop_code_hash(
        &self,
        tenant: TenantId,
        group_id: Uuid7,
        expected_version: u64,
        upgraded: SecretCodeHash,
    ) -> bool {
        let mut guard = self.lock();
        let Some(rec) = guard.group_stop_codes.get_mut(&(tenant, group_id)) else {
            return false;
        };
        if rec.version != expected_version {
            return false;
        }
        rec.hash = upgraded;
        true
    }

    fn put_device_secret(&self, tenant: TenantId, device: HostId, sealed: EncryptedField) {
        self.lock().device_secrets.insert((tenant, device), sealed);
    }

    fn get_device_secret(&self, tenant: TenantId, device: HostId) -> Option<EncryptedField> {
        self.lock().device_secrets.get(&(tenant, device)).cloned()
    }

    fn append_audit(&self, entry: UnlockAuditEntry) {
        self.lock().audit.push(entry);
    }

    fn list_audit(&self, tenant: TenantId) -> Vec<UnlockAuditEntry> {
        let tenant_str = tenant.0.to_string();
        self.lock()
            .audit
            .iter()
            .filter(|e| e.tenant == tenant_str)
            .cloned()
            .collect()
    }

    fn set_pending_cli_lockout_reset(&self, tenant: TenantId, device: HostId, reset_id: Uuid7) {
        self.lock()
            .cli_lockout_resets
            .insert((tenant, device), reset_id);
    }

    fn pending_cli_lockout_reset(&self, tenant: TenantId, device: HostId) -> Option<Uuid7> {
        self.lock()
            .cli_lockout_resets
            .get(&(tenant, device))
            .copied()
    }

    fn confirm_cli_lockout_reset(&self, tenant: TenantId, device: HostId, reset_id: Uuid7) -> bool {
        let mut guard = self.lock();
        if guard.cli_lockout_resets.get(&(tenant, device)) == Some(&reset_id) {
            guard.cli_lockout_resets.remove(&(tenant, device));
            return true;
        }
        false
    }

    fn set_pending_release(
        &self,
        tenant: TenantId,
        device: HostId,
        nonce: [u8; 16],
        encoded: Vec<u8>,
    ) {
        self.lock()
            .pending_releases
            .insert((tenant, device), (nonce, encoded));
    }

    fn pending_release(&self, tenant: TenantId, device: HostId) -> Option<([u8; 16], Vec<u8>)> {
        self.lock().pending_releases.get(&(tenant, device)).cloned()
    }

    fn confirm_release(&self, tenant: TenantId, device: HostId, nonce: &[u8; 16]) -> bool {
        let mut guard = self.lock();
        if guard
            .pending_releases
            .get(&(tenant, device))
            .is_some_and(|(stored, _)| stored == nonce)
        {
            guard.pending_releases.remove(&(tenant, device));
            return true;
        }
        false
    }

    fn insert_pending_release_request(
        &self,
        record: PendingReleaseRecord,
        max_per_tenant: usize,
        audit: UnlockAuditEntry,
    ) -> Result<(), UnlockError> {
        let mut guard = self.lock();
        let tenant = record.tenant;
        let tenant_count = guard
            .pending_release_requests
            .values()
            .filter(|r| r.tenant == tenant)
            .count();
        if tenant_count >= max_per_tenant {
            guard
                .pending_release_requests
                .retain(|_, r| r.tenant != tenant || r.status == TokenStatus::PendingApproval);
        }
        let pending_count = guard
            .pending_release_requests
            .values()
            .filter(|r| r.tenant == tenant && r.status == TokenStatus::PendingApproval)
            .count();
        if pending_count >= max_per_tenant {
            return Err(UnlockError::InvalidState(
                "too many pending device release requests for tenant",
            ));
        }
        guard.pending_release_requests.insert(record.id, record);
        guard.audit.push(audit);
        Ok(())
    }

    fn get_pending_release_request(
        &self,
        tenant: TenantId,
        release_id: Uuid7,
    ) -> Option<PendingReleaseRecord> {
        self.lock()
            .pending_release_requests
            .get(&release_id)
            .filter(|r| r.tenant == tenant)
            .cloned()
    }

    fn approve_pending_release_request(
        &self,
        tenant: TenantId,
        release_id: Uuid7,
        approver: Uuid7,
        now: Timestamp,
        denial_audit: ReleaseDenialAuditFn<'_>,
        issue: ReleaseIssueFn<'_>,
    ) -> Result<IssuedReleaseCommand, UnlockError> {
        let mut guard = self.lock();
        let snapshot = guard
            .pending_release_requests
            .get(&release_id)
            .filter(|r| r.tenant == tenant)
            .cloned()
            .ok_or(UnlockError::NotFound("device release request"))?;
        if snapshot.status != TokenStatus::PendingApproval {
            return Err(UnlockError::InvalidState(
                "device release request is not pending approval",
            ));
        }
        if approver == snapshot.issuer {
            guard.audit.push(denial_audit(&snapshot));
            return Err(UnlockError::SelfApprovalForbidden);
        }
        let (issued, audit_entry) = issue(&snapshot)?;
        if let Some(rec) = guard.pending_release_requests.get_mut(&release_id) {
            rec.status = TokenStatus::Active;
            rec.approver = Some(approver);
            rec.approved_at = Some(now);
        }
        guard.pending_releases.insert(
            (tenant, snapshot.device),
            (issued.nonce, issued.command_bytes.clone()),
        );
        guard.audit.push(audit_entry);
        Ok(issued)
    }
}

/// Core break-glass unlock service coordinating signing, four-eyes approval,
/// revocation, escrowed group stop codes, escrowed daily-code secrets, and
/// audit logging.
pub struct UnlockService {
    recovery_store: RecoveryStore,
    signer: Arc<dyn Signer + Send + Sync>,
    unlock_kid: Kid,
    kek: Arc<dyn KekProvider>,
    store: Arc<dyn UnlockStore>,
    clock: Arc<dyn Clock + Send + Sync>,
    policy: UnlockPolicy,
    hash_semaphore: Arc<tokio::sync::Semaphore>,
}

impl fmt::Debug for UnlockService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockService")
            .field("unlock_kid", &self.unlock_kid)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl UnlockService {
    /// Creates a new [`UnlockService`].
    pub fn new(
        signer: Arc<dyn Signer + Send + Sync>,
        unlock_kid: Kid,
        kek: Arc<dyn KekProvider>,
        store: Arc<dyn UnlockStore>,
        clock: Arc<dyn Clock + Send + Sync>,
        policy: UnlockPolicy,
    ) -> Self {
        Self {
            recovery_store: RecoveryStore::Memory,
            signer,
            unlock_kid,
            kek,
            store,
            clock,
            policy,
            hash_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_STOP_CODE_HASHES)),
        }
    }

    /// Attaches a PostgreSQL [`crate::db::Database`] so all unlock tokens, group stop-code
    /// hashes, escrowed daily secrets, pending lockout resets, pending release
    /// commands, and audit logs persist across server restarts (#222).
    #[must_use]
    pub fn with_database(mut self, db: crate::db::Database, stable_kek: bool) -> Self {
        self.recovery_store = RecoveryStore::Production {
            db: Some(db),
            stable_kek,
        };
        self
    }

    pub(crate) fn with_production_recovery(
        mut self,
        db: Option<&crate::db::Database>,
        stable_kek: bool,
    ) -> Self {
        self.recovery_store = RecoveryStore::Production {
            db: db.cloned(),
            stable_kek,
        };
        self
    }

    /// Issues an unlock token (or creates a `PendingApproval` record when
    /// tenant policy requires four-eyes approval for any requested operation).
    ///
    /// # Errors
    ///
    /// [`UnlockError`] on invalid claims, missing required ticket, or signing
    /// failure.
    pub async fn issue_token(&self, req: IssueTokenRequest) -> Result<IssueOutcome, UnlockError> {
        self.issue(req, None).await
    }

    async fn issue(
        &self,
        req: IssueTokenRequest,
        recovery: Option<RecoveryScope>,
    ) -> Result<IssueOutcome, UnlockError> {
        let now = self.clock.now();
        validate_reason_and_ticket(
            &req.reason,
            req.ticket.as_deref(),
            self.policy.require_ticket,
        )?;

        let lifetime_secs = req
            .lifetime_secs
            .unwrap_or(self.policy.default_lifetime_secs);
        let max_secs = self.policy.max_lifetime_secs.min(MAX_LIFETIME.as_secs());
        if lifetime_secs == 0 || lifetime_secs > max_secs {
            return Err(UnlockError::InvalidRequest(format!(
                "lifetime_secs must be between 1 and {max_secs}"
            )));
        }
        let lifetime_micros = i64::try_from(lifetime_secs)
            .ok()
            .and_then(|s| s.checked_mul(1_000_000))
            .ok_or_else(|| UnlockError::InvalidRequest("lifetime overflow".to_owned()))?;
        let expires = Timestamp::from_unix_micros(
            now.unix_micros()
                .checked_add(lifetime_micros)
                .ok_or_else(|| UnlockError::InvalidRequest("expiry out of range".to_owned()))?,
        )
        .ok_or_else(|| UnlockError::InvalidRequest("expiry out of range".to_owned()))?;

        let nonce = random_nonce().map_err(|e| UnlockError::Crypto(e.to_string()))?;
        let id = new_uuid7(now)?;
        let claims = Claims {
            kid: self.unlock_kid,
            device: req.device,
            tenant: req.tenant,
            ops: req.ops,
            not_before: now,
            expires,
            nonce,
            issuer: req.issuer,
            reason: req.reason.clone(),
            ticket: req.ticket.clone(),
            single_use: req.single_use,
        };
        claims
            .validate()
            .map_err(|e: ClaimsError| UnlockError::InvalidRequest(e.to_string()))?;

        if recovery.is_some_and(|scope| scope.source.version <= scope.destination.version) {
            return Err(UnlockError::InvalidRequest(
                "recovery destination must be older than source".into(),
            ));
        }
        if recovery.is_some() {
            self.recovery_store.require_issuance()?;
        }
        let needs_approval = self.policy.requires_dual_approval(req.ops);
        let mut record = UnlockTokenRecord {
            delivery: None,
            id,
            tenant: req.tenant,
            device: req.device,
            kid: self.unlock_kid,
            recovery,
            ops: req.ops,
            nonce,
            issuer: req.issuer,
            approver: None,
            reason: req.reason.clone(),
            ticket: req.ticket.clone(),
            single_use: req.single_use,
            not_before: now,
            expires,
            created_at: now,
            approved_at: None,
            revoked_at: None,
            revoked_by: None,
            used_at: None,
            status: if needs_approval {
                TokenStatus::PendingApproval
            } else {
                TokenStatus::Active
            },
        };

        if needs_approval {
            self.save_token(
                &record,
                None,
                UnlockAuditEntry {
                    at: now.to_string(),
                    tenant: req.tenant.0.to_string(),
                    actor: req.issuer.to_string(),
                    action: UnlockAuditAction::TokenApprovalRequested,
                    device: Some(req.device.0.to_string()),
                    group_id: None,
                    token_id: Some(id.to_string()),
                    recovery,
                    ops: ops_labels(req.ops),
                    reason: Some(req.reason),
                    ticket: req.ticket,
                },
            )
            .await?;
            return Ok(IssueOutcome::PendingApproval(record));
        }

        let text = self.sign_token(claims, record.recovery.as_ref())?;
        record.delivery = self.seal_delivery(&record, &text)?;
        self.save_token(
            &record,
            None,
            UnlockAuditEntry {
                at: now.to_string(),
                tenant: req.tenant.0.to_string(),
                actor: req.issuer.to_string(),
                action: UnlockAuditAction::TokenIssued,
                device: Some(req.device.0.to_string()),
                group_id: None,
                token_id: Some(id.to_string()),
                recovery,
                ops: ops_labels(req.ops),
                reason: Some(req.reason),
                ticket: req.ticket,
            },
        )
        .await?;
        Ok(IssueOutcome::Issued(IssuedUnlockToken {
            record,
            token: text,
        }))
    }

    fn sign_token(
        &self,
        claims: Claims,
        recovery: Option<&RecoveryScope>,
    ) -> Result<Secret<String>, UnlockError> {
        match recovery {
            Some(scope) => recovery::sign(&claims, scope, self.signer.as_ref()),
            None => UnlockToken::sign(claims, self.signer.as_ref()).map(|t| t.to_text()),
        }
        .map(Secret::new)
        .map_err(|e| UnlockError::Crypto(e.to_string()))
    }

    fn seal_delivery(
        &self,
        record: &UnlockTokenRecord,
        token: &Secret<String>,
    ) -> Result<Option<EncryptedField>, UnlockError> {
        if record.recovery.is_none() {
            return Ok(None);
        }
        let row = record.id.to_string();
        EncryptedField::seal(
            &delivery_context(record.tenant, &row),
            token.expose().as_bytes(),
            self.kek.as_ref(),
        )
        .map(Some)
        .map_err(|e| UnlockError::Crypto(e.to_string()))
    }

    /// Retrieves the original signature without consuming, extending or reissuing it.
    pub(crate) async fn recovery_grant(
        &self,
        tenant: TenantId,
        device: HostId,
        scope: &RecoveryScope,
    ) -> Result<Option<Secret<Vec<u8>>>, UnlockError> {
        let now = self.clock.now();
        let records = if let Some(db) = self.recovery_store.database() {
            persistence::for_delivery(db, tenant, device, scope).await?
        } else {
            self.store.list_tokens(tenant, Some(device))
        };
        let mut pending = false;
        for record in records
            .iter()
            .filter(|r| r.recovery.as_ref() == Some(scope))
        {
            match record.effective_status(now) {
                TokenStatus::PendingApproval => pending = true,
                TokenStatus::Active if now >= record.not_before => {
                    let row = record.id.to_string();
                    let sealed = record.delivery.as_ref().ok_or_else(|| {
                        UnlockError::Crypto("missing sealed recovery approval".into())
                    })?;
                    let mut plain = sealed
                        .open(&delivery_context(tenant, &row), self.kek.as_ref())
                        .map_err(|e| UnlockError::Crypto(e.to_string()))?;
                    return Ok(Some(Secret::new(std::mem::take(&mut *plain))));
                }
                _ => {}
            }
        }
        if pending {
            return Err(UnlockError::InvalidState("recovery approval pending"));
        }
        Ok(None)
    }

    /// Second-admin approval for a `PendingApproval` token (four-eyes).
    ///
    /// Signs and releases the token once. Refuses self-approval.
    ///
    /// # Errors
    ///
    /// [`UnlockError::NotFound`], [`UnlockError::InvalidState`],
    /// [`UnlockError::SelfApprovalForbidden`], or [`UnlockError::Crypto`].
    pub async fn approve_token(
        &self,
        tenant: TenantId,
        token_id: Uuid7,
        approver: Uuid7,
    ) -> Result<IssuedUnlockToken, UnlockError> {
        let now = self.clock.now();
        let mut record = self
            .get_token(tenant, token_id)
            .await?
            .ok_or(UnlockError::NotFound("unlock token"))?;
        if record.status != TokenStatus::PendingApproval {
            return Err(UnlockError::InvalidState(
                "unlock token is not pending approval",
            ));
        }
        if approver == record.issuer {
            self.audit_denial(
                &record,
                UnlockAuditEntry {
                    at: now.to_string(),
                    tenant: tenant.0.to_string(),
                    actor: approver.to_string(),
                    action: UnlockAuditAction::TokenSelfApprovalDenied,
                    device: Some(record.device.0.to_string()),
                    group_id: None,
                    token_id: Some(record.id.to_string()),
                    recovery: record.recovery,
                    ops: ops_labels(record.ops),
                    reason: Some(record.reason.clone()),
                    ticket: record.ticket.clone(),
                },
            )
            .await?;
            return Err(UnlockError::SelfApprovalForbidden);
        }
        // Re-anchor validity window from approval time while preserving the
        // requested duration.
        let duration = record
            .expires
            .unix_micros()
            .saturating_sub(record.not_before.unix_micros());
        let new_expires = Timestamp::from_unix_micros(
            now.unix_micros()
                .checked_add(duration)
                .ok_or_else(|| UnlockError::InvalidRequest("expiry out of range".to_owned()))?,
        )
        .ok_or_else(|| UnlockError::InvalidRequest("expiry out of range".to_owned()))?;

        let claims = Claims {
            kid: record.kid,
            device: record.device,
            tenant: record.tenant,
            ops: record.ops,
            not_before: now,
            expires: new_expires,
            nonce: record.nonce,
            issuer: record.issuer,
            reason: record.reason.clone(),
            ticket: record.ticket.clone(),
            single_use: record.single_use,
        };
        let text = self.sign_token(claims, record.recovery.as_ref())?;

        if record.recovery.is_some() {
            self.recovery_store.require_issuance()?;
        }
        let previous = record.clone();
        record.delivery = self.seal_delivery(&record, &text)?;
        record.not_before = now;
        record.expires = new_expires;
        record.approver = Some(approver);
        record.approved_at = Some(now);
        record.status = TokenStatus::Active;
        self.save_token(
            &record,
            Some(&previous),
            UnlockAuditEntry {
                at: now.to_string(),
                tenant: tenant.0.to_string(),
                actor: approver.to_string(),
                action: UnlockAuditAction::TokenApproved,
                device: Some(record.device.0.to_string()),
                group_id: None,
                token_id: Some(record.id.to_string()),
                recovery: record.recovery,
                ops: ops_labels(record.ops),
                reason: Some(record.reason.clone()),
                ticket: record.ticket.clone(),
            },
        )
        .await?;

        Ok(IssuedUnlockToken {
            record,
            token: text,
        })
    }

    /// Revokes a token. `PendingApproval` tokens become [`TokenStatus::Revoked`]
    /// immediately; `Active` tokens enter [`TokenStatus::RevokedPendingCheckin`]
    /// until the device acknowledges revocation on check-in.
    ///
    /// # Errors
    ///
    /// [`UnlockError::NotFound`] or [`UnlockError::InvalidState`].
    pub async fn revoke_token(
        &self,
        tenant: TenantId,
        token_id: Uuid7,
        actor: Uuid7,
        reason: Option<String>,
    ) -> Result<UnlockTokenRecord, UnlockError> {
        let now = self.clock.now();
        let mut record = self
            .get_token(tenant, token_id)
            .await?
            .ok_or(UnlockError::NotFound("unlock token"))?;
        let previous = record.clone();
        let next_status = match record.effective_status(now) {
            TokenStatus::PendingApproval => TokenStatus::Revoked,
            TokenStatus::Active => TokenStatus::RevokedPendingCheckin,
            TokenStatus::RevokedPendingCheckin | TokenStatus::Revoked => {
                return Err(UnlockError::InvalidState("unlock token is already revoked"));
            }
            TokenStatus::Used => {
                if !record.single_use {
                    TokenStatus::RevokedPendingCheckin
                } else {
                    return Err(UnlockError::InvalidState(
                        "unlock token was already redeemed",
                    ));
                }
            }
            TokenStatus::Expired => {
                return Err(UnlockError::InvalidState(
                    "unlock token has already expired",
                ));
            }
        };
        record.status = next_status;
        record.delivery = None;
        record.revoked_at = Some(now);
        record.revoked_by = Some(actor);
        self.save_token(
            &record,
            Some(&previous),
            UnlockAuditEntry {
                at: now.to_string(),
                tenant: tenant.0.to_string(),
                actor: actor.to_string(),
                action: UnlockAuditAction::TokenRevoked,
                device: Some(record.device.0.to_string()),
                group_id: None,
                token_id: Some(record.id.to_string()),
                recovery: record.recovery,
                ops: ops_labels(record.ops),
                reason,
                ticket: record.ticket.clone(),
            },
        )
        .await?;
        Ok(record)
    }

    /// Returns the nonces of revoked tokens awaiting check-in delivery for
    /// `(tenant, device)`.
    pub async fn pending_revocations(
        &self,
        tenant: TenantId,
        device: HostId,
    ) -> Result<Vec<[u8; 16]>, UnlockError> {
        if let Some(db) = self.recovery_store.database() {
            return persistence::pending(db, tenant, device).await;
        }
        Ok(self.store.pending_revocations(tenant, device))
    }

    /// Confirms that `device` received and applied revocations for `nonces`,
    /// moving them from `revoked_pending_checkin` to `revoked`.
    pub async fn confirm_revocations(
        &self,
        tenant: TenantId,
        device: HostId,
        nonces: &[[u8; 16]],
    ) -> Result<Vec<Uuid7>, UnlockError> {
        let now = self.clock.now();
        if let Some(db) = self.recovery_store.database() {
            return persistence::confirm(db, tenant, device, nonces, now).await;
        }
        let confirmed = self.store.confirm_revocations(tenant, device, nonces);
        for id in &confirmed {
            if let Some(rec) = self.store.get_token(tenant, *id) {
                self.store.append_audit(
                    rec.device_audit(UnlockAuditAction::TokenRevocationConfirmed, now),
                );
            }
        }
        Ok(confirmed)
    }

    /// Records that `device` redeemed the token with `nonce`.
    pub async fn record_token_used(
        &self,
        tenant: TenantId,
        device: HostId,
        nonce: &[u8; 16],
    ) -> Result<Option<UnlockTokenRecord>, UnlockError> {
        let now = self.clock.now();
        if let Some(db) = self.recovery_store.database() {
            return persistence::mark_used(db, tenant, device, nonce, now).await;
        }
        let Some(rec) = self.store.mark_used(tenant, device, nonce, now) else {
            return Ok(None);
        };
        self.store
            .append_audit(rec.device_audit(UnlockAuditAction::TokenUsed, now));
        Ok(Some(rec))
    }

    /// Lists tokens for `tenant` (optionally filtered by `device`), with
    /// effective status computed at the current clock time.
    pub async fn list_tokens(
        &self,
        tenant: TenantId,
        device: Option<HostId>,
    ) -> Result<Vec<UnlockTokenRecord>, UnlockError> {
        let now = self.clock.now();
        let mut records = if let Some(db) = self.recovery_store.database() {
            persistence::list(db, tenant, device).await?
        } else {
            self.store.list_tokens(tenant, device)
        };
        for record in &mut records {
            record.status = record.effective_status(now);
        }
        Ok(records)
    }

    /// Builds the tenant's unlock usage and audit report.
    pub async fn usage_report(&self, tenant: TenantId) -> Result<UnlockUsageReport, UnlockError> {
        let tokens = self.list_tokens(tenant, None).await?;
        let audit_log = if let Some(db) = self.recovery_store.database() {
            persistence::audit_entries(db, tenant).await?
        } else {
            self.store.list_audit(tenant)
        };
        let mut report = UnlockUsageReport {
            pending_approval: 0,
            active: 0,
            used: 0,
            expired: 0,
            revoked: 0,
            daily_code_views: 0,
            stop_code_views: 0,
            audit_log,
        };
        for tok in &tokens {
            match tok.status {
                TokenStatus::PendingApproval => report.pending_approval += 1,
                TokenStatus::Active => report.active += 1,
                TokenStatus::Used => report.used += 1,
                TokenStatus::Expired => report.expired += 1,
                TokenStatus::RevokedPendingCheckin | TokenStatus::Revoked => report.revoked += 1,
            }
        }
        for entry in &report.audit_log {
            match entry.action {
                UnlockAuditAction::DailyCodeViewed => report.daily_code_views += 1,
                UnlockAuditAction::StopCodeViewed => report.stop_code_views += 1,
                _ => {}
            }
        }
        Ok(report)
    }

    /// Sets or rotates a per-group stop/uninstall code (#222 mechanism B).
    ///
    /// Stores **only** the salted Argon2id [`SecretCodeHash`] (pushed to agents
    /// in policy). Plaintext is never stored, escrowed, or returned by any API.
    ///
    /// # Errors
    ///
    /// [`UnlockError::InvalidRequest`] if the plaintext fails validation,
    /// [`UnlockError::Crypto`] on hashing failure, or [`UnlockError::Storage`]
    /// on database failure.
    pub async fn set_group_stop_code(
        &self,
        tenant: TenantId,
        group_id: Uuid7,
        actor: Uuid7,
        plaintext: &str,
    ) -> Result<GroupStopCodeRecord, UnlockError> {
        let now = self.clock.now();
        validate_secret(plaintext)
            .map_err(|e: SecretCodeError| UnlockError::InvalidRequest(e.to_string()))?;
        let permit = self
            .hash_semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| UnlockError::Crypto("stop-code hashing pool closed".to_owned()))?;
        let secret = Secret::new(plaintext.to_owned());
        let params = self.policy.stop_code_argon2;
        let hash = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            SecretCodeHash::hash_argon2id(secret.expose(), params)
        })
        .await
        .map_err(|_| UnlockError::Crypto("stop-code hashing worker failed".to_owned()))?
        .map_err(|e| UnlockError::Crypto(e.to_string()))?;
        let entry = UnlockAuditEntry {
            at: now.to_string(),
            tenant: tenant.0.to_string(),
            actor: actor.to_string(),
            action: UnlockAuditAction::StopCodeRotated,
            device: None,
            group_id: Some(group_id.to_string()),
            token_id: None,
            recovery: None,
            ops: Vec::new(),
            reason: None,
            ticket: None,
        };
        let draft = GroupStopCodeRecord {
            tenant,
            group_id,
            hash,
            version: 0,
            rotated_at: now,
            rotated_by: actor,
        };
        if let Some(db) = self.recovery_store.database() {
            return persistence::rotate_group_stop_code(db, draft, &entry).await;
        }
        let record = self.store.rotate_group_stop_code(draft);
        self.store.append_audit(entry);
        Ok(record)
    }

    /// Verifies `candidate` against the stored group stop code in constant
    /// time and transparently upgrades legacy PBKDF2 or outdated Argon2id
    /// hashes to [`UnlockPolicy::stop_code_argon2`] when valid (#227).
    ///
    /// # Errors
    ///
    /// [`UnlockError::NotFound`] if the group has no stop code configured,
    /// [`UnlockError::Crypto`] if re-hashing fails, or [`UnlockError::Storage`]
    /// on database failure.
    pub async fn verify_group_stop_code(
        &self,
        tenant: TenantId,
        group_id: Uuid7,
        candidate: &str,
    ) -> Result<bool, UnlockError> {
        let rec = if let Some(db) = self.recovery_store.database() {
            persistence::get_group_stop_code(db, tenant, group_id).await?
        } else {
            self.store.get_group_stop_code(tenant, group_id)
        }
        .ok_or(UnlockError::NotFound("group stop code"))?;
        let permit = self
            .hash_semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| UnlockError::Crypto("stop-code verification pool closed".to_owned()))?;
        let stored_hash = rec.hash.clone();
        let candidate_secret = Secret::new(candidate.to_owned());
        let params = self.policy.stop_code_argon2;
        let outcome = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            stored_hash.verify_and_upgrade(candidate_secret.expose(), params)
        })
        .await
        .map_err(|_| UnlockError::Crypto("stop-code verification worker failed".to_owned()))?
        .map_err(|e| UnlockError::Crypto(e.to_string()))?;
        match outcome {
            VerifyOutcome::Invalid => Ok(false),
            VerifyOutcome::Valid => Ok(true),
            VerifyOutcome::ValidRehashed(upgraded) => {
                if let Some(db) = self.recovery_store.database() {
                    let _ = persistence::upgrade_group_stop_code_hash(
                        db,
                        tenant,
                        group_id,
                        rec.version,
                        &upgraded,
                    )
                    .await;
                } else {
                    let _ = self.store.upgrade_group_stop_code_hash(
                        tenant,
                        group_id,
                        rec.version,
                        upgraded,
                    );
                }
                Ok(true)
            }
        }
    }

    /// Returns non-secret metadata for a group's stop code with `code` set to
    /// `"***redacted***"`.
    ///
    /// # Errors
    ///
    /// [`UnlockError::NotFound`] if the group has no stop code configured, or
    /// [`UnlockError::Storage`] on database failure.
    pub async fn group_stop_code_summary(
        &self,
        tenant: TenantId,
        group_id: Uuid7,
    ) -> Result<GroupStopCodeSummary, UnlockError> {
        let rec = if let Some(db) = self.recovery_store.database() {
            persistence::get_group_stop_code(db, tenant, group_id).await?
        } else {
            self.store.get_group_stop_code(tenant, group_id)
        }
        .ok_or(UnlockError::NotFound("group stop code"))?;
        Ok(GroupStopCodeSummary {
            group_id: rec.group_id.to_string(),
            code: REDACTED_CODE,
            version: rec.version,
            rotated_at: rec.rotated_at.to_string(),
            rotated_by: rec.rotated_by.to_string(),
        })
    }

    /// Returns non-secret hash parameter metadata for a per-group stop code
    /// and records an audit entry (#222 mechanism B). Plaintext is never stored
    /// or returned; `code` is always `"***redacted***"`. Callers MUST verify
    /// `agent.stopcode.read` permission first.
    ///
    /// # Errors
    ///
    /// [`UnlockError::NotFound`] if the group has no stop code configured, or
    /// [`UnlockError::Storage`] on database failure.
    pub async fn read_group_stop_code_metadata(
        &self,
        tenant: TenantId,
        group_id: Uuid7,
        actor: Uuid7,
    ) -> Result<GroupStopCodeDetail, UnlockError> {
        let now = self.clock.now();
        let rec = if let Some(db) = self.recovery_store.database() {
            persistence::get_group_stop_code(db, tenant, group_id).await?
        } else {
            self.store.get_group_stop_code(tenant, group_id)
        }
        .ok_or(UnlockError::NotFound("group stop code"))?;
        let entry = UnlockAuditEntry {
            at: now.to_string(),
            tenant: tenant.0.to_string(),
            actor: actor.to_string(),
            action: UnlockAuditAction::StopCodeViewed,
            device: None,
            group_id: Some(group_id.to_string()),
            token_id: None,
            recovery: None,
            ops: Vec::new(),
            reason: None,
            ticket: None,
        };
        if let Some(db) = self.recovery_store.database() {
            persistence::append_standard_audit(db, tenant, &entry).await?;
        } else {
            self.store.append_audit(entry);
        }
        Ok(GroupStopCodeDetail {
            group_id: rec.group_id.to_string(),
            code: REDACTED_CODE,
            version: rec.version,
            rotated_at: rec.rotated_at.to_string(),
            rotated_by: rec.rotated_by.to_string(),
            hash_metadata: StopCodeHashMetadata::from_hash(&rec.hash),
        })
    }

    /// Generates and escrows a per-device 256-bit daily-code secret (#222 C),
    /// returning the secret once for delivery to the device during enrolment.
    ///
    /// # Errors
    ///
    /// [`UnlockError::Crypto`] if CSPRNG or envelope sealing fails, or
    /// [`UnlockError::Storage`] on database failure.
    pub async fn enroll_device_daily_secret(
        &self,
        tenant: TenantId,
        device: HostId,
        actor: Uuid7,
    ) -> Result<DeviceSecret, UnlockError> {
        self.enroll_device_daily_secret_in_tx(tenant, device, actor, None)
            .await
    }

    pub(crate) async fn enroll_device_daily_secret_in_tx(
        &self,
        tenant: TenantId,
        device: HostId,
        actor: Uuid7,
        tx: Option<&mut crate::db::TenantTx>,
    ) -> Result<DeviceSecret, UnlockError> {
        let secret = DeviceSecret::generate().map_err(|e| UnlockError::Crypto(e.to_string()))?;
        self.escrow_device_daily_secret_in_tx(tenant, device, actor, secret.clone(), tx)
            .await?;
        Ok(secret)
    }

    /// Escrows a device-generated 256-bit offline daily-code secret (#222
    /// Mechanism C, #223) encrypted at rest under this service's KEK.
    ///
    /// # Errors
    ///
    /// [`UnlockError::Crypto`] if envelope encryption fails, or
    /// [`UnlockError::Storage`] on database failure or unstable production KEK.
    pub async fn escrow_device_daily_secret(
        &self,
        tenant: TenantId,
        device: HostId,
        actor: Uuid7,
        secret: DeviceSecret,
    ) -> Result<(), UnlockError> {
        self.escrow_device_daily_secret_in_tx(tenant, device, actor, secret, None)
            .await
    }

    pub(crate) async fn escrow_device_daily_secret_in_tx(
        &self,
        tenant: TenantId,
        device: HostId,
        actor: Uuid7,
        secret: DeviceSecret,
        tx: Option<&mut crate::db::TenantTx>,
    ) -> Result<(), UnlockError> {
        if self.recovery_store.database().is_some() {
            self.recovery_store.require_issuance()?;
        }
        let now = self.clock.now();
        let row_id = device.0.to_string();
        let ctx = RowContext {
            tenant_id: tenant,
            table: TABLE_DEVICE_DAILY_SECRET,
            column: COL_DEVICE_DAILY_SECRET,
            row_id: &row_id,
        };
        let sealed = EncryptedField::seal(&ctx, secret.as_bytes(), self.kek.as_ref())
            .map_err(|e| UnlockError::Crypto(e.to_string()))?;
        let entry = UnlockAuditEntry {
            at: now.to_string(),
            tenant: tenant.0.to_string(),
            actor: actor.to_string(),
            action: UnlockAuditAction::DailySecretEnrolled,
            device: Some(device.0.to_string()),
            group_id: None,
            token_id: None,
            recovery: None,
            ops: Vec::new(),
            reason: None,
            ticket: None,
        };
        if let Some(db) = self.recovery_store.database() {
            if let Some(tx) = tx {
                persistence::put_device_secret_in_tx(tx, tenant, device, &sealed, &entry).await?;
            } else {
                persistence::put_device_secret(db, tenant, device, &sealed, &entry).await?;
            }
        } else {
            self.store.put_device_secret(tenant, device, sealed);
            self.store.append_audit(entry);
        }
        Ok(())
    }

    /// Derives a device's offline daily code for `day` (or today UTC if `None`)
    /// and `ops`, appending an audit entry. Callers MUST verify
    /// `agent.unlock.dailycode.view` permission first.
    ///
    /// # Errors
    ///
    /// [`UnlockError::InvalidRequest`], [`UnlockError::TicketRequired`],
    /// [`UnlockError::NotFound`], [`UnlockError::Crypto`], or
    /// [`UnlockError::Storage`].
    #[allow(clippy::too_many_arguments)]
    pub async fn view_daily_code(
        &self,
        tenant: TenantId,
        device: HostId,
        actor: Uuid7,
        ops: Operations,
        day: Option<UtcDay>,
        reason: String,
        ticket: Option<String>,
    ) -> Result<(UtcDay, Secret<String>), UnlockError> {
        let now = self.clock.now();
        if ops.iter().count() != 1 {
            return Err(UnlockError::InvalidRequest(
                "daily code must specify exactly one operation".to_owned(),
            ));
        }
        let today = UtcDay::from_timestamp(now);
        let day = day.unwrap_or(today);
        if day.to_unix_days().abs_diff(today.to_unix_days()) > u64::from(MAX_TOLERANCE_DAYS) {
            return Err(UnlockError::InvalidRequest(format!(
                "day must be within {MAX_TOLERANCE_DAYS} UTC day of today"
            )));
        }
        validate_reason_and_ticket(&reason, ticket.as_deref(), self.policy.require_ticket)?;
        let sealed = if let Some(db) = self.recovery_store.database() {
            persistence::get_device_secret(db, tenant, device).await?
        } else {
            self.store.get_device_secret(tenant, device)
        }
        .ok_or(UnlockError::NotFound("device daily-code secret"))?;
        let row_id = device.0.to_string();
        let ctx = RowContext {
            tenant_id: tenant,
            table: TABLE_DEVICE_DAILY_SECRET,
            column: COL_DEVICE_DAILY_SECRET,
            row_id: &row_id,
        };
        let opened = sealed
            .open(&ctx, self.kek.as_ref())
            .map_err(|e| UnlockError::Crypto(e.to_string()))?;
        let key_bytes: [u8; 32] = opened
            .as_slice()
            .try_into()
            .map_err(|_| UnlockError::Crypto("invalid escrowed secret length".to_owned()))?;
        let secret = DeviceSecret::from_bytes(key_bytes);
        let code = DailyCode::derive(&secret, day, ops);

        let entry = UnlockAuditEntry {
            at: now.to_string(),
            tenant: tenant.0.to_string(),
            actor: actor.to_string(),
            action: UnlockAuditAction::DailyCodeViewed,
            device: Some(device.0.to_string()),
            group_id: None,
            token_id: None,
            recovery: None,
            ops: ops_labels(ops),
            reason: Some(reason),
            ticket,
        };
        if let Some(db) = self.recovery_store.database() {
            persistence::append_standard_audit(db, tenant, &entry).await?;
        } else {
            self.store.append_audit(entry);
        }
        Ok((day, Secret::new(code.to_text())))
    }

    /// Queues a remote CLI lockout reset for `(tenant, device)` to be delivered
    /// on its next authenticated check-in (#222 mechanism D).
    ///
    /// # Errors
    ///
    /// [`UnlockError::InvalidRequest`] if `reason` is invalid,
    /// [`UnlockError::Crypto`] if UUID generation fails, or
    /// [`UnlockError::Storage`] on database failure.
    pub async fn request_cli_lockout_reset(
        &self,
        tenant: TenantId,
        device: HostId,
        actor: Uuid7,
        reason: String,
    ) -> Result<Uuid7, UnlockError> {
        let now = self.clock.now();
        validate_reason_and_ticket(&reason, None, false)?;
        let reset_id = new_uuid7(now)?;
        let entry = UnlockAuditEntry {
            at: now.to_string(),
            tenant: tenant.0.to_string(),
            actor: actor.to_string(),
            action: UnlockAuditAction::CliLockoutResetRequested,
            device: Some(device.0.to_string()),
            group_id: None,
            token_id: Some(reset_id.to_string()),
            recovery: None,
            ops: Vec::new(),
            reason: Some(reason),
            ticket: None,
        };
        if let Some(db) = self.recovery_store.database() {
            persistence::set_pending_cli_lockout_reset(db, tenant, device, reset_id, &entry)
                .await?;
        } else {
            self.store
                .set_pending_cli_lockout_reset(tenant, device, reset_id);
            self.store.append_audit(entry);
        }
        Ok(reset_id)
    }

    /// Returns the pending remote CLI lockout reset ID for `(tenant, device)`.
    pub async fn pending_cli_lockout_reset(
        &self,
        tenant: TenantId,
        device: HostId,
    ) -> Result<Option<Uuid7>, UnlockError> {
        if let Some(db) = self.recovery_store.database() {
            return persistence::pending_cli_lockout_reset(db, tenant, device).await;
        }
        Ok(self.store.pending_cli_lockout_reset(tenant, device))
    }

    /// Records check-in confirmation of a remote CLI lockout reset (#222 D).
    pub async fn confirm_cli_lockout_reset(
        &self,
        tenant: TenantId,
        device: HostId,
        reset_id: Uuid7,
    ) -> Result<bool, UnlockError> {
        let now = self.clock.now();
        let entry = UnlockAuditEntry {
            at: now.to_string(),
            tenant: tenant.0.to_string(),
            actor: device.0.to_string(),
            action: UnlockAuditAction::CliLockoutResetConfirmed,
            device: Some(device.0.to_string()),
            group_id: None,
            token_id: Some(reset_id.to_string()),
            recovery: None,
            ops: Vec::new(),
            reason: None,
            ticket: None,
        };
        if let Some(db) = self.recovery_store.database() {
            return persistence::confirm_cli_lockout_reset(db, tenant, device, reset_id, &entry)
                .await;
        }
        let confirmed = self
            .store
            .confirm_cli_lockout_reset(tenant, device, reset_id);
        if confirmed {
            self.store.append_audit(entry);
        }
        Ok(confirmed)
    }

    /// Requests a signed [`ReleaseCommand`] for `(tenant, device)` allowing
    /// clean uninstallation once explicitly released from management when
    /// `uninstall.allow_without_token_when_unmanaged` is enabled (#222).
    ///
    /// Enforces [`UnlockPolicy::require_ticket`] and
    /// [`UnlockPolicy::requires_dual_approval`] for [`Operation::Uninstall`],
    /// returning [`ReleaseOutcome::PendingApproval`] until a second distinct
    /// administrator approves via [`Self::approve_release_command`].
    ///
    /// # Errors
    ///
    /// [`UnlockError::InvalidRequest`], [`UnlockError::TicketRequired`],
    /// [`UnlockError::InvalidState`], [`UnlockError::Crypto`], or
    /// [`UnlockError::Storage`].
    pub async fn request_release_command(
        &self,
        tenant: TenantId,
        device: HostId,
        actor: Uuid7,
        reason: String,
        ticket: Option<String>,
        lifetime_secs: Option<u64>,
    ) -> Result<ReleaseOutcome, UnlockError> {
        let now = self.clock.now();
        validate_reason_and_ticket(&reason, ticket.as_deref(), self.policy.require_ticket)?;
        let lifetime = lifetime_secs.unwrap_or(self.policy.default_lifetime_secs);
        let max_secs = self.policy.max_lifetime_secs.min(MAX_LIFETIME.as_secs());
        if lifetime == 0 || lifetime > max_secs {
            return Err(UnlockError::InvalidRequest(format!(
                "lifetime_secs must be between 1 and {max_secs}"
            )));
        }
        let lifetime_micros = i64::try_from(lifetime)
            .ok()
            .and_then(|s| s.checked_mul(1_000_000))
            .ok_or_else(|| UnlockError::InvalidRequest("lifetime overflow".to_owned()))?;
        let _expires_check = Timestamp::from_unix_micros(
            now.unix_micros()
                .checked_add(lifetime_micros)
                .ok_or_else(|| UnlockError::InvalidRequest("expiry out of range".to_owned()))?,
        )
        .ok_or_else(|| UnlockError::InvalidRequest("expiry out of range".to_owned()))?;

        if self.policy.requires_uninstall_dual_approval() {
            let id = new_uuid7(now)?;
            let record = PendingReleaseRecord {
                id,
                tenant,
                device,
                issuer: actor,
                approver: None,
                reason: reason.clone(),
                ticket: ticket.clone(),
                lifetime_secs: lifetime,
                created_at: now,
                approved_at: None,
                status: TokenStatus::PendingApproval,
            };
            let entry = UnlockAuditEntry {
                at: now.to_string(),
                tenant: tenant.0.to_string(),
                actor: actor.to_string(),
                action: UnlockAuditAction::TokenApprovalRequested,
                device: Some(device.0.to_string()),
                group_id: None,
                token_id: Some(id.to_string()),
                recovery: None,
                ops: vec![Operation::Uninstall.label().to_owned()],
                reason: Some(reason),
                ticket,
            };
            if let Some(db) = self.recovery_store.database() {
                persistence::insert_pending_release_request(
                    db,
                    &record,
                    MAX_PENDING_RELEASE_REQUESTS_PER_TENANT,
                    &entry,
                )
                .await?;
            } else {
                self.store.insert_pending_release_request(
                    record.clone(),
                    MAX_PENDING_RELEASE_REQUESTS_PER_TENANT,
                    entry,
                )?;
            }
            return Ok(ReleaseOutcome::PendingApproval(record));
        }

        let issued = self
            .sign_and_queue_release(tenant, device, actor, reason, ticket, lifetime, now)
            .await?;
        Ok(ReleaseOutcome::Issued(issued))
    }

    /// Looks up a persisted four-eyes device release request belonging to
    /// `tenant` (#222).
    ///
    /// # Errors
    ///
    /// [`UnlockError::Storage`] when PostgreSQL storage fails.
    pub async fn pending_release_request(
        &self,
        tenant: TenantId,
        release_id: Uuid7,
    ) -> Result<Option<PendingReleaseRecord>, UnlockError> {
        if let Some(db) = self.recovery_store.database() {
            persistence::get_pending_release_request(db, tenant, release_id).await
        } else {
            Ok(self.store.get_pending_release_request(tenant, release_id))
        }
    }

    /// Second-admin approval for a pending four-eyes device release request (#222).
    ///
    /// Signs and queues the [`ReleaseCommand`] once. Refuses self-approval.
    ///
    /// # Errors
    ///
    /// [`UnlockError::NotFound`], [`UnlockError::InvalidState`],
    /// [`UnlockError::SelfApprovalForbidden`], [`UnlockError::Crypto`], or
    /// [`UnlockError::Storage`].
    pub async fn approve_release_command(
        &self,
        tenant: TenantId,
        release_id: Uuid7,
        approver: Uuid7,
    ) -> Result<IssuedReleaseCommand, UnlockError> {
        let now = self.clock.now();
        let denial_audit = |snapshot: &PendingReleaseRecord| UnlockAuditEntry {
            at: now.to_string(),
            tenant: tenant.0.to_string(),
            actor: approver.to_string(),
            action: UnlockAuditAction::TokenSelfApprovalDenied,
            device: Some(snapshot.device.0.to_string()),
            group_id: None,
            token_id: Some(snapshot.id.to_string()),
            recovery: None,
            ops: vec![Operation::Uninstall.label().to_owned()],
            reason: Some(snapshot.reason.clone()),
            ticket: snapshot.ticket.clone(),
        };
        let issue = |snapshot: &PendingReleaseRecord| {
            self.build_signed_release(
                tenant,
                snapshot.device,
                approver,
                snapshot.reason.clone(),
                snapshot.ticket.clone(),
                snapshot.lifetime_secs,
                Some(snapshot.id),
                now,
            )
        };
        if let Some(db) = self.recovery_store.database() {
            persistence::approve_pending_release_request(
                db,
                tenant,
                release_id,
                approver,
                now,
                &denial_audit,
                &issue,
            )
            .await
        } else {
            self.store.approve_pending_release_request(
                tenant,
                release_id,
                approver,
                now,
                &denial_audit,
                &issue,
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_signed_release(
        &self,
        tenant: TenantId,
        device: HostId,
        actor: Uuid7,
        reason: String,
        ticket: Option<String>,
        lifetime: u64,
        token_id: Option<Uuid7>,
        now: Timestamp,
    ) -> Result<(IssuedReleaseCommand, UnlockAuditEntry), UnlockError> {
        let lifetime_micros = i64::try_from(lifetime)
            .ok()
            .and_then(|s| s.checked_mul(1_000_000))
            .ok_or_else(|| UnlockError::InvalidRequest("lifetime overflow".to_owned()))?;
        let expires = Timestamp::from_unix_micros(
            now.unix_micros()
                .checked_add(lifetime_micros)
                .ok_or_else(|| UnlockError::InvalidRequest("expiry out of range".to_owned()))?,
        )
        .ok_or_else(|| UnlockError::InvalidRequest("expiry out of range".to_owned()))?;
        let nonce = random_nonce().map_err(|e| UnlockError::Crypto(e.to_string()))?;
        let claims = ReleaseClaims {
            kid: self.unlock_kid,
            device,
            tenant,
            issued_at: now,
            expires,
            nonce,
            issuer: actor,
            reason: reason.clone(),
        };
        let cmd = ReleaseCommand::sign(claims, self.signer.as_ref())
            .map_err(|e| UnlockError::Crypto(e.to_string()))?;
        let encoded = cmd.encode();
        let command_text = cmd.to_text();
        let entry = UnlockAuditEntry {
            at: now.to_string(),
            tenant: tenant.0.to_string(),
            actor: actor.to_string(),
            action: UnlockAuditAction::DeviceReleaseIssued,
            device: Some(device.0.to_string()),
            group_id: None,
            token_id: token_id.map(|id| id.to_string()),
            recovery: None,
            ops: vec![Operation::Uninstall.label().to_owned()],
            reason: Some(reason),
            ticket,
        };
        Ok((
            IssuedReleaseCommand {
                nonce,
                issued_at: now,
                expires,
                command_text,
                command_bytes: encoded,
            },
            entry,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    async fn sign_and_queue_release(
        &self,
        tenant: TenantId,
        device: HostId,
        actor: Uuid7,
        reason: String,
        ticket: Option<String>,
        lifetime: u64,
        now: Timestamp,
    ) -> Result<IssuedReleaseCommand, UnlockError> {
        let (issued, entry) =
            self.build_signed_release(tenant, device, actor, reason, ticket, lifetime, None, now)?;
        if let Some(db) = self.recovery_store.database() {
            persistence::set_pending_release(
                db,
                tenant,
                device,
                issued.nonce,
                &issued.command_bytes,
                &entry,
            )
            .await?;
        } else {
            self.store.set_pending_release(
                tenant,
                device,
                issued.nonce,
                issued.command_bytes.clone(),
            );
            self.store.append_audit(entry);
        }
        Ok(issued)
    }

    /// Issues and queues a signed [`ReleaseCommand`] immediately when tenant
    /// policy does not require a ticket or dual approval for
    /// [`Operation::Uninstall`] (#222). Callers supporting tickets or
    /// four-eyes approval should use [`Self::request_release_command`].
    ///
    /// # Errors
    ///
    /// [`UnlockError::InvalidRequest`], [`UnlockError::TicketRequired`],
    /// [`UnlockError::InvalidState`], [`UnlockError::Crypto`], or
    /// [`UnlockError::Storage`].
    pub async fn issue_release_command(
        &self,
        tenant: TenantId,
        device: HostId,
        actor: Uuid7,
        reason: String,
        lifetime_secs: Option<u64>,
    ) -> Result<IssuedReleaseCommand, UnlockError> {
        validate_reason_and_ticket(&reason, None, self.policy.require_ticket)?;
        if self.policy.requires_uninstall_dual_approval() {
            return Err(UnlockError::InvalidState(
                "device release requires dual approval; use request_release_command",
            ));
        }
        match self
            .request_release_command(tenant, device, actor, reason, None, lifetime_secs)
            .await?
        {
            ReleaseOutcome::Issued(issued) => Ok(issued),
            ReleaseOutcome::PendingApproval(_) => Err(UnlockError::InvalidState(
                "device release requires dual approval; use request_release_command",
            )),
        }
    }

    /// Returns the pending signed release command bytes for `(tenant, device)`.
    pub async fn pending_release_command(
        &self,
        tenant: TenantId,
        device: HostId,
    ) -> Result<Option<Vec<u8>>, UnlockError> {
        if let Some(db) = self.recovery_store.database() {
            return Ok(persistence::pending_release(db, tenant, device)
                .await?
                .map(|(_, bytes)| bytes));
        }
        Ok(self
            .store
            .pending_release(tenant, device)
            .map(|(_, bytes)| bytes))
    }

    /// Records check-in confirmation that `device` verified and persisted the
    /// release command matching `nonce` (#222).
    pub async fn confirm_release_command(
        &self,
        tenant: TenantId,
        device: HostId,
        nonce: &[u8; 16],
    ) -> Result<bool, UnlockError> {
        let now = self.clock.now();
        let entry = UnlockAuditEntry {
            at: now.to_string(),
            tenant: tenant.0.to_string(),
            actor: device.0.to_string(),
            action: UnlockAuditAction::DeviceReleaseConfirmed,
            device: Some(device.0.to_string()),
            group_id: None,
            token_id: None,
            recovery: None,
            ops: vec![Operation::Uninstall.label().to_owned()],
            reason: None,
            ticket: None,
        };
        if let Some(db) = self.recovery_store.database() {
            return persistence::confirm_release(db, tenant, device, nonce, &entry).await;
        }
        let confirmed = self.store.confirm_release(tenant, device, nonce);
        if confirmed {
            self.store.append_audit(entry);
        }
        Ok(confirmed)
    }
}

fn validate_reason_and_ticket(
    reason: &str,
    ticket: Option<&str>,
    require_ticket: bool,
) -> Result<(), UnlockError> {
    if reason.is_empty() || reason.len() > MAX_REASON || reason.chars().any(char::is_control) {
        return Err(UnlockError::InvalidRequest(
            "reason must be 1 to 128 bytes with no control characters".to_owned(),
        ));
    }
    match ticket {
        None if require_ticket => return Err(UnlockError::TicketRequired),
        Some(t) if t.is_empty() || t.len() > MAX_TICKET || t.chars().any(char::is_control) => {
            return Err(UnlockError::InvalidRequest(
                "ticket must be 1 to 64 bytes with no control characters".to_owned(),
            ));
        }
        _ => {}
    }
    Ok(())
}

fn ops_labels(ops: Operations) -> Vec<String> {
    ops.iter().map(|op| op.label().to_owned()).collect()
}

/// Builds a fresh RFC 9562 UUIDv7 timestamped at `now` with OS random bits.
fn new_uuid7(now: Timestamp) -> Result<Uuid7, UnlockError> {
    let mut b = random_nonce().map_err(|e| UnlockError::Crypto(e.to_string()))?;
    let millis = u64::try_from(now.unix_micros().max(0) / 1000).unwrap_or(0);
    let ts_bytes = millis.to_be_bytes();
    b[0] = ts_bytes[2];
    b[1] = ts_bytes[3];
    b[2] = ts_bytes[4];
    b[3] = ts_bytes[5];
    b[4] = ts_bytes[6];
    b[5] = ts_bytes[7];
    b[6] = (b[6] & 0x0f) | 0x70;
    b[8] = (b[8] & 0x3f) | 0x80;
    Uuid7::from_bytes(b).ok_or_else(|| UnlockError::Crypto("failed to build UUIDv7".to_owned()))
}

// ---------------------------------------------------------------------------
// Authenticated Admin HTTP API (/api/v1/...)
// ---------------------------------------------------------------------------

/// Authenticated HTTP routes for break-glass unlock management (#222).
#[derive(Clone)]
pub struct UnlockRoutes {
    /// Core unlock service.
    pub service: Arc<UnlockService>,
    /// Admin API token verifier (`Authorization: Bearer ...`).
    pub tokens: Arc<dyn TokenStore>,
    /// Clock used to check admin token expiry.
    pub clock: Arc<dyn Clock + Send + Sync>,
}

impl fmt::Debug for UnlockRoutes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockRoutes").finish_non_exhaustive()
    }
}

impl UnlockRoutes {
    /// Builds the Axum [`Router`] for all break-glass unlock endpoints.
    pub fn routes(self) -> Router {
        self.routes_with_updates(None)
    }

    /// Mounts recovery issuance when a verified update release store is attached.
    pub fn routes_with_updates(
        self,
        updates: Option<Arc<crate::update::MemoryUpdateStore>>,
    ) -> Router {
        let mut router = Router::new();
        if let Some(updates) = updates {
            router = router.route(
                "/api/v1/devices/{id}/recovery-approvals",
                post(http_issue_recovery).layer(Extension(updates)),
            );
        }
        router
            .route("/api/v1/devices/{id}/unlock-tokens", post(http_issue_token))
            .route(
                "/api/v1/unlock-tokens/{id}/approve",
                post(http_approve_token),
            )
            .route("/api/v1/unlock-tokens/{id}", delete(http_revoke_token))
            .route("/api/v1/unlock-tokens", get(http_list_tokens))
            .route("/api/v1/unlock-usage", get(http_usage_report))
            .route(
                "/api/v1/groups/{id}/stop-code",
                post(http_set_group_stop_code).get(http_get_group_stop_code),
            )
            .route(
                "/api/v1/devices/{id}/daily-code",
                post(http_view_daily_code),
            )
            .route(
                "/api/v1/devices/{id}/cli-lockout-reset",
                post(http_request_cli_lockout_reset),
            )
            .route("/api/v1/devices/{id}/release", post(http_issue_release))
            .route("/api/v1/releases/{id}/approve", post(http_approve_release))
            .with_state(self)
    }

    fn authenticate(
        &self,
        headers: &HeaderMap,
        required_scope: &str,
    ) -> Result<(VerifiedToken, Uuid7), Box<Response>> {
        let auth = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                Box::new(problem(
                    StatusCode::UNAUTHORIZED,
                    "missing or invalid authorization header",
                ))
            })?;
        let now = self.clock.now();
        let verified = self
            .tokens
            .verify_authorization_header(auth, Some(required_scope), now)
            .map_err(|rej| match rej {
                VerifyRejection::MissingScope => Box::new(problem(
                    StatusCode::FORBIDDEN,
                    format!("missing required permission `{required_scope}`"),
                )),
                VerifyRejection::Malformed
                | VerifyRejection::InvalidCredentials
                | VerifyRejection::Revoked
                | VerifyRejection::Expired => Box::new(problem(
                    StatusCode::UNAUTHORIZED,
                    "invalid or expired admin credentials",
                )),
            })?;
        let actor = actor_uuid(&verified)?;
        Ok((verified, actor))
    }
}

fn problem(status: StatusCode, detail: impl Into<String>) -> Response {
    let mut p = Problem::for_status(status);
    p.detail = detail.into();
    p.into_response()
}

fn no_store_json(status: StatusCode, body: serde_json::Value) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn query_param<'a>(raw_query: Option<&'a str>, key: &str) -> Option<&'a str> {
    raw_query?.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        (k == key).then_some(v)
    })
}

/// Derives the authenticated administrator's [`Uuid7`] strictly from the
/// verified token principal (`created_by`, falling back to `id` if empty).
/// Client-supplied headers are never trusted for audit identity or four-eyes
/// checks.
fn actor_uuid(verified: &VerifiedToken) -> Result<Uuid7, Box<Response>> {
    let principal = verified.created_by.trim();
    if let Ok(explicit) = Uuid7::from_str(principal) {
        return Ok(explicit);
    }
    let key = if principal.is_empty() {
        format!(
            "palisade-admin-token-v1\x00{}\x00{}",
            verified.tenant.0, verified.id
        )
    } else {
        format!(
            "palisade-admin-principal-v1\x00{}\x00{principal}",
            verified.tenant.0
        )
    };
    id_for(&key)
        .ok_or_else(|| Box::new(problem(StatusCode::INTERNAL_SERVER_ERROR, "actor ID error")))
}

/// The ID that tokens and the audit record give the administrator
/// `principal`, who may not have a UUID.
pub(crate) fn person_id(tenant: TenantId, principal: &str) -> Option<Uuid7> {
    Uuid7::from_str(principal).ok().or_else(|| {
        id_for(&format!(
            "palisade-admin-principal-v1\x00{}\x00{principal}",
            tenant.0
        ))
    })
}

fn id_for(key: &str) -> Option<Uuid7> {
    let digest = ring::digest::digest(&ring::digest::SHA256, key.as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest.as_ref()[..16]);
    b[6] = (b[6] & 0x0f) | 0x70;
    b[8] = (b[8] & 0x3f) | 0x80;
    Uuid7::from_bytes(b)
}

fn parse_uuid7(raw: &str, name: &str) -> Result<Uuid7, Box<Response>> {
    Uuid7::from_str(raw).map_err(|_| {
        Box::new(problem(
            StatusCode::BAD_REQUEST,
            format!("invalid {name} UUIDv7"),
        ))
    })
}

fn parse_ops(labels: &[String]) -> Result<Operations, Box<Response>> {
    let mut parsed = Vec::with_capacity(labels.len());
    for label in labels {
        let Some(op) = Operation::from_label(label) else {
            return Err(Box::new(problem(
                StatusCode::BAD_REQUEST,
                format!("unknown unlock operation `{label}`"),
            )));
        };
        parsed.push(op);
    }
    Operations::new(&parsed).ok_or_else(|| {
        Box::new(problem(
            StatusCode::BAD_REQUEST,
            "at least one unlock operation is required",
        ))
    })
}

fn unlock_err_response(err: UnlockError) -> Response {
    let status = match &err {
        UnlockError::InvalidRequest(_) | UnlockError::TicketRequired => StatusCode::BAD_REQUEST,
        UnlockError::NotFound(_) => StatusCode::NOT_FOUND,
        UnlockError::InvalidState(_) => StatusCode::CONFLICT,
        UnlockError::SelfApprovalForbidden => StatusCode::FORBIDDEN,
        UnlockError::Storage => StatusCode::SERVICE_UNAVAILABLE,
        UnlockError::Crypto(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    problem(status, err.to_string())
}

fn token_record_json(r: &UnlockTokenRecord) -> serde_json::Value {
    let mut value = json!({
        "id": r.id.to_string(),
        "device_id": r.device.0.to_string(),
        "ops": ops_labels(r.ops),
        "issuer": r.issuer.to_string(),
        "approver": r.approver.map(|u| u.to_string()),
        "reason": r.reason,
        "ticket": r.ticket,
        "single_use": r.single_use,
        "not_before": r.not_before.to_string(),
        "expires": r.expires.to_string(),
        "created_at": r.created_at.to_string(),
        "approved_at": r.approved_at.map(|t| t.to_string()),
        "revoked_at": r.revoked_at.map(|t| t.to_string()),
        "used_at": r.used_at.map(|t| t.to_string()),
        "status": r.status,
    });
    if let Some(scope) = r.recovery {
        value["recovery"] = json!(scope);
    }
    value
}

// Never silently discard a transaction or release binding on the v1 endpoint.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueTokenBody {
    ops: Vec<String>,
    reason: String,
    #[serde(default)]
    ticket: Option<String>,
    #[serde(default)]
    lifetime_secs: Option<u64>,
    #[serde(default = "default_single_use")]
    single_use: bool,
}

const fn default_single_use() -> bool {
    true
}

async fn http_issue_token(
    State(state): State<UnlockRoutes>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
    Json(body): Json<IssueTokenBody>,
) -> Response {
    let (tok, actor) = match state.authenticate(&headers, PERM_UNLOCK_ISSUE) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let device = match parse_uuid7(&device_id, "device id") {
        Ok(id) => HostId(id),
        Err(resp) => return *resp,
    };
    let ops = match parse_ops(&body.ops) {
        Ok(ops) => ops,
        Err(resp) => return *resp,
    };
    issue_response(
        state
            .service
            .issue_token(IssueTokenRequest {
                tenant: tok.tenant,
                device,
                issuer: actor,
                ops,
                reason: body.reason,
                ticket: body.ticket,
                lifetime_secs: body.lifetime_secs,
                single_use: body.single_use,
            })
            .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryRequest {
    transaction: Option<Uuid7>,
    rollout: Option<Uuid7>,
    arch: Arch,
    source_version: AgentVersion,
    destination_version: AgentVersion,
    reason: String,
    ticket: Option<String>,
    lifetime_secs: Option<u64>,
}

async fn http_issue_recovery(
    State(state): State<UnlockRoutes>,
    Extension(updates): Extension<Arc<crate::update::MemoryUpdateStore>>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
    Json(body): Json<RecoveryRequest>,
) -> Response {
    let (tok, actor) = match state.authenticate(&headers, PERM_UNLOCK_ISSUE) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let device = match parse_uuid7(&device_id, "device id") {
        Ok(id) => HostId(id),
        Err(resp) => return *resp,
    };
    let release = |version| {
        updates
            .release(version, body.arch)
            .map(|r| RecoveryRelease::from(&r.manifest))
    };
    let (Some(source), Some(destination)) = (
        release(body.source_version),
        release(body.destination_version),
    ) else {
        return unlock_err_response(UnlockError::NotFound("verified release"));
    };
    let transaction = match (body.transaction, body.rollout) {
        (Some(transaction), None) => transaction,
        (None, Some(id)) => match updates.rollout(tok.tenant, id) {
            Ok(r) if r.arch == body.arch && r.target_version == body.source_version => {
                recovery::rollout_transaction(id, device)
            }
            Ok(_) | Err(crate::update::UpdateStoreError::RolloutNotFound) => {
                return unlock_err_response(UnlockError::NotFound("matching rollout"));
            }
            Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        },
        _ => {
            return unlock_err_response(UnlockError::InvalidRequest(
                "supply either transaction or rollout".into(),
            ));
        }
    };
    let scope = RecoveryScope {
        transaction,
        arch: body.arch,
        source,
        destination,
    };
    let req = IssueTokenRequest {
        tenant: tok.tenant,
        device,
        issuer: actor,
        ops: Operations::DOWNGRADE,
        reason: body.reason,
        ticket: body.ticket,
        lifetime_secs: body.lifetime_secs,
        single_use: true,
    };
    issue_response(state.service.issue(req, Some(scope)).await)
}

fn issue_response(outcome: Result<IssueOutcome, UnlockError>) -> Response {
    match outcome {
        Ok(IssueOutcome::Issued(issued)) => {
            let qr = QrCode::encode_text(issued.token.expose()).ok();
            no_store_json(
                StatusCode::CREATED,
                json!({
                    "token": issued.token.expose(),
                    "qr_ascii": qr.as_ref().map(QrCode::render_ascii),
                    "qr_unicode": qr.as_ref().map(|q| q.render_unicode(false)),
                    "record": token_record_json(&issued.record),
                }),
            )
        }
        Ok(IssueOutcome::PendingApproval(record)) => (
            StatusCode::ACCEPTED,
            Json(json!({
                "record": token_record_json(&record),
            })),
        )
            .into_response(),
        Err(err) => unlock_err_response(err),
    }
}

async fn http_approve_token(
    State(state): State<UnlockRoutes>,
    headers: HeaderMap,
    Path(token_id): Path<String>,
) -> Response {
    let (tok, actor) = match state.authenticate(&headers, PERM_UNLOCK_APPROVE) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let id = match parse_uuid7(&token_id, "token id") {
        Ok(id) => id,
        Err(resp) => return *resp,
    };
    match state.service.approve_token(tok.tenant, id, actor).await {
        Ok(issued) => {
            let qr = QrCode::encode_text(issued.token.expose()).ok();
            no_store_json(
                StatusCode::OK,
                json!({
                    "token": issued.token.expose(),
                    "qr_ascii": qr.as_ref().map(QrCode::render_ascii),
                    "qr_unicode": qr.as_ref().map(|q| q.render_unicode(false)),
                    "record": token_record_json(&issued.record),
                }),
            )
        }
        Err(err) => unlock_err_response(err),
    }
}

async fn http_revoke_token(
    State(state): State<UnlockRoutes>,
    headers: HeaderMap,
    Path(token_id): Path<String>,
) -> Response {
    let (tok, actor) = match state.authenticate(&headers, PERM_UNLOCK_REVOKE) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let id = match parse_uuid7(&token_id, "token id") {
        Ok(id) => id,
        Err(resp) => return *resp,
    };
    match state
        .service
        .revoke_token(tok.tenant, id, actor, None)
        .await
    {
        Ok(record) => (
            StatusCode::OK,
            Json(json!({ "record": token_record_json(&record) })),
        )
            .into_response(),
        Err(err) => unlock_err_response(err),
    }
}

async fn http_list_tokens(
    State(state): State<UnlockRoutes>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let (tok, _) = match state.authenticate(&headers, PERM_UNLOCK_AUDIT) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let device = match query_param(raw_query.as_deref(), "device_id") {
        Some(raw) => match parse_uuid7(raw, "device_id") {
            Ok(id) => Some(HostId(id)),
            Err(resp) => return *resp,
        },
        None => None,
    };
    let records = match state.service.list_tokens(tok.tenant, device).await {
        Ok(r) => r,
        Err(e) => return unlock_err_response(e),
    };
    let items: Vec<_> = records.iter().map(token_record_json).collect();
    (StatusCode::OK, Json(json!({ "tokens": items }))).into_response()
}

async fn http_usage_report(State(state): State<UnlockRoutes>, headers: HeaderMap) -> Response {
    let (tok, _) = match state.authenticate(&headers, PERM_UNLOCK_AUDIT) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let report = match state.service.usage_report(tok.tenant).await {
        Ok(r) => r,
        Err(e) => return unlock_err_response(e),
    };
    (StatusCode::OK, Json(report)).into_response()
}

#[derive(Deserialize)]
struct SetStopCodeBody {
    code: String,
    #[serde(default)]
    escrow_for_reveal: bool,
}

async fn http_set_group_stop_code(
    State(state): State<UnlockRoutes>,
    headers: HeaderMap,
    Path(group_id): Path<String>,
    Json(body): Json<SetStopCodeBody>,
) -> Response {
    let (tok, actor) = match state.authenticate(&headers, PERM_STOPCODE_WRITE) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let group_id = match parse_uuid7(&group_id, "group id") {
        Ok(id) => id,
        Err(resp) => return *resp,
    };
    if body.escrow_for_reveal {
        return problem(
            StatusCode::BAD_REQUEST,
            "group stop code plaintext is never stored or escrowed",
        );
    }
    match state
        .service
        .set_group_stop_code(tok.tenant, group_id, actor, &body.code)
        .await
    {
        Ok(rec) => (
            StatusCode::OK,
            Json(GroupStopCodeSummary {
                group_id: rec.group_id.to_string(),
                code: REDACTED_CODE,
                version: rec.version,
                rotated_at: rec.rotated_at.to_string(),
                rotated_by: rec.rotated_by.to_string(),
            }),
        )
            .into_response(),
        Err(err) => unlock_err_response(err),
    }
}

async fn http_get_group_stop_code(
    State(state): State<UnlockRoutes>,
    headers: HeaderMap,
    Path(group_id): Path<String>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let include_hash_metadata = query_param(raw_query.as_deref(), "include_hash_metadata")
        == Some("true")
        || query_param(raw_query.as_deref(), "reveal") == Some("true");
    let required_scope = if include_hash_metadata {
        PERM_STOPCODE_READ
    } else {
        PERM_UNLOCK_AUDIT
    };
    let (tok, actor) = match state.authenticate(&headers, required_scope) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let group_id = match parse_uuid7(&group_id, "group id") {
        Ok(id) => id,
        Err(resp) => return *resp,
    };
    if include_hash_metadata {
        match state
            .service
            .read_group_stop_code_metadata(tok.tenant, group_id, actor)
            .await
        {
            Ok(detail) => no_store_json(StatusCode::OK, json!(detail)),
            Err(err) => unlock_err_response(err),
        }
    } else {
        match state
            .service
            .group_stop_code_summary(tok.tenant, group_id)
            .await
        {
            Ok(summary) => (StatusCode::OK, Json(summary)).into_response(),
            Err(err) => unlock_err_response(err),
        }
    }
}

#[derive(Deserialize)]
struct DailyCodeBody {
    ops: Vec<String>,
    reason: String,
    #[serde(default)]
    ticket: Option<String>,
    #[serde(default)]
    day: Option<String>,
}

async fn http_view_daily_code(
    State(state): State<UnlockRoutes>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
    Json(body): Json<DailyCodeBody>,
) -> Response {
    let (tok, actor) = match state.authenticate(&headers, PERM_DAILYCODE_VIEW) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let device = match parse_uuid7(&device_id, "device id") {
        Ok(id) => HostId(id),
        Err(resp) => return *resp,
    };
    let ops = match parse_ops(&body.ops) {
        Ok(ops) => ops,
        Err(resp) => return *resp,
    };
    let day = match body.day.as_deref() {
        Some(raw) => match UtcDay::parse_iso(raw) {
            Ok(d) => Some(d),
            Err(_) => {
                return problem(
                    StatusCode::BAD_REQUEST,
                    "day must be an ISO UTC date (YYYY-MM-DD)",
                );
            }
        },
        None => None,
    };
    match state
        .service
        .view_daily_code(
            tok.tenant,
            device,
            actor,
            ops,
            day,
            body.reason,
            body.ticket,
        )
        .await
    {
        Ok((day, code)) => no_store_json(
            StatusCode::OK,
            json!({
                "device_id": device.0.to_string(),
                "day": day.format_iso(),
                "ops": ops_labels(ops),
                "code": code.expose(),
            }),
        ),
        Err(err) => unlock_err_response(err),
    }
}

#[derive(Deserialize)]
struct CliLockoutResetBody {
    reason: String,
}

async fn http_request_cli_lockout_reset(
    State(state): State<UnlockRoutes>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
    Json(body): Json<CliLockoutResetBody>,
) -> Response {
    let (tok, actor) = match state.authenticate(&headers, PERM_UNLOCK_ISSUE) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let device = match parse_uuid7(&device_id, "device id") {
        Ok(id) => HostId(id),
        Err(resp) => return *resp,
    };
    match state
        .service
        .request_cli_lockout_reset(tok.tenant, device, actor, body.reason)
        .await
    {
        Ok(reset_id) => (
            StatusCode::ACCEPTED,
            Json(json!({
                "device_id": device.0.to_string(),
                "reset_id": reset_id.to_string(),
                "status": "pending_checkin",
            })),
        )
            .into_response(),
        Err(err) => unlock_err_response(err),
    }
}

#[derive(Deserialize)]
struct ReleaseDeviceBody {
    reason: String,
    #[serde(default)]
    ticket: Option<String>,
    #[serde(default)]
    lifetime_secs: Option<u64>,
}

fn release_record_json(r: &PendingReleaseRecord) -> serde_json::Value {
    json!({
        "id": r.id.to_string(),
        "device_id": r.device.0.to_string(),
        "issuer": r.issuer.to_string(),
        "approver": r.approver.map(|u| u.to_string()),
        "reason": r.reason,
        "ticket": r.ticket,
        "lifetime_secs": r.lifetime_secs,
        "created_at": r.created_at.to_string(),
        "approved_at": r.approved_at.map(|t| t.to_string()),
        "status": r.status,
    })
}

async fn http_issue_release(
    State(state): State<UnlockRoutes>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
    Json(body): Json<ReleaseDeviceBody>,
) -> Response {
    let (tok, actor) = match state.authenticate(&headers, PERM_UNLOCK_ISSUE) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let device = match parse_uuid7(&device_id, "device id") {
        Ok(id) => HostId(id),
        Err(resp) => return *resp,
    };
    match state
        .service
        .request_release_command(
            tok.tenant,
            device,
            actor,
            body.reason,
            body.ticket,
            body.lifetime_secs,
        )
        .await
    {
        Ok(ReleaseOutcome::Issued(issued)) => no_store_json(
            StatusCode::CREATED,
            json!({
                "device_id": device.0.to_string(),
                "issued_at": issued.issued_at.to_string(),
                "expires": issued.expires.to_string(),
                "command": issued.command_text,
                "status": "pending_checkin",
            }),
        ),
        Ok(ReleaseOutcome::PendingApproval(record)) => (
            StatusCode::ACCEPTED,
            Json(json!({
                "record": release_record_json(&record),
            })),
        )
            .into_response(),
        Err(err) => unlock_err_response(err),
    }
}

async fn http_approve_release(
    State(state): State<UnlockRoutes>,
    headers: HeaderMap,
    Path(release_id): Path<String>,
) -> Response {
    let (tok, actor) = match state.authenticate(&headers, PERM_UNLOCK_APPROVE) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let id = match parse_uuid7(&release_id, "release id") {
        Ok(id) => id,
        Err(resp) => return *resp,
    };
    match state
        .service
        .approve_release_command(tok.tenant, id, actor)
        .await
    {
        Ok(issued) => no_store_json(
            StatusCode::OK,
            json!({
                "issued_at": issued.issued_at.to_string(),
                "expires": issued.expires.to_string(),
                "command": issued.command_text,
                "status": "pending_checkin",
            }),
        ),
        Err(err) => unlock_err_response(err),
    }
}

#[cfg(test)]
mod tests {
    mod recovery_approvals;

    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use palisade_proto::pki::secret_code::{HashAlgorithm, MIN_ITERATIONS};
    use palisade_proto::pki::{
        FixedClock, KeyPurpose, KeyStatus, SignatureAlgorithm, SkewTolerance, SoftwareSigner,
        TrustSet, TrustedKey, Validity,
    };
    use palisade_proto::secrets::envelope::{KekId, SoftwareKekProvider};
    use tower::ServiceExt as _;

    use crate::token::{CreateTokenRequest, MemoryTokenStore};

    const TEST_ARGON2: Argon2Params = Argon2Params {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };

    fn uuid(n: u8) -> Uuid7 {
        let mut b = [n; 16];
        b[6] = 0x70 | (n & 0x0f);
        b[8] = 0x80 | (n & 0x3f);
        Uuid7::from_bytes(b).unwrap()
    }

    fn now() -> Timestamp {
        Timestamp::from_str("2026-11-30T12:00:00.000000Z").unwrap()
    }

    struct Harness {
        service: Arc<UnlockService>,
        trust: TrustSet,
        tokens: Arc<MemoryTokenStore>,
        router: Router,
        tenant: TenantId,
        device: HostId,
    }

    fn harness(policy: UnlockPolicy) -> Harness {
        harness_with_updates(policy, None)
    }

    fn harness_with_updates(
        policy: UnlockPolicy,
        updates: Option<Arc<crate::update::MemoryUpdateStore>>,
    ) -> Harness {
        let mut signer = SoftwareSigner::new();
        let p384 = SignatureAlgorithm::EcdsaP384Sha384;
        let root_kid = signer.generate(KeyPurpose::RootCa, p384).unwrap();
        let unlock_kid = signer.generate(KeyPurpose::UnlockToken, p384).unwrap();
        let validity = Validity::new(Timestamp::MIN, Timestamp::MAX).unwrap();
        let mut trust = TrustSet::new(1, now(), &[p384]).unwrap();
        trust
            .add_trust_key(
                TrustedKey::new(
                    signer.public_key(&root_kid).unwrap(),
                    KeyPurpose::RootCa,
                    p384,
                    KeyStatus::Active,
                    validity,
                )
                .unwrap(),
            )
            .unwrap();
        trust
            .add_unlock_key(
                TrustedKey::new(
                    signer.public_key(&unlock_kid).unwrap(),
                    KeyPurpose::UnlockToken,
                    p384,
                    KeyStatus::Active,
                    validity,
                )
                .unwrap(),
            )
            .unwrap();

        let kek = Arc::new(SoftwareKekProvider::generate(KekId::new("kek-test").unwrap()).unwrap());
        let store = Arc::new(MemoryUnlockStore::default());
        let clock = Arc::new(FixedClock(now()));
        let service = Arc::new(UnlockService::new(
            Arc::new(signer),
            unlock_kid,
            kek,
            store,
            clock.clone(),
            policy,
        ));
        let tokens = Arc::new(MemoryTokenStore::default());
        let router = UnlockRoutes {
            service: service.clone(),
            tokens: tokens.clone(),
            clock,
        }
        .routes_with_updates(updates);
        Harness {
            service,
            trust,
            tokens,
            router,
            tenant: TenantId(uuid(1)),
            device: HostId(uuid(2)),
        }
    }

    fn bearer_as(
        store: &MemoryTokenStore,
        tenant: TenantId,
        created_by: &str,
        scopes: &[&str],
    ) -> String {
        let issued = store
            .issue(
                CreateTokenRequest {
                    tenant,
                    env: "test".to_owned(),
                    scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                    description: "test".to_owned(),
                    created_by: created_by.to_owned(),
                    expires_at: None,
                },
                now(),
            )
            .unwrap();
        format!("Bearer {}", issued.token.expose())
    }

    async fn json_body(resp: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn issue_verify_revoke_and_confirm_lifecycle() {
        let h = harness(UnlockPolicy {
            stop_code_argon2: TEST_ARGON2,
            ..UnlockPolicy::default()
        });
        let admin = uuid(10);
        let outcome = h
            .service
            .issue_token(IssueTokenRequest {
                tenant: h.tenant,
                device: h.device,
                issuer: admin,
                ops: Operations::new(&[Operation::Stop]).unwrap(),
                reason: "Emergency maintenance".to_owned(),
                ticket: Some("INC-42".to_owned()),
                lifetime_secs: None,
                single_use: true,
            })
            .await
            .unwrap();
        let IssueOutcome::Issued(issued) = outcome else {
            panic!("expected immediate issuance");
        };

        // Issued token verifies offline against the device's trust set.
        let decoded = UnlockToken::from_text(issued.token.expose()).unwrap();
        let claims = decoded
            .verify(&h.trust, h.device, h.tenant, now(), SkewTolerance::DEFAULT)
            .unwrap();
        assert_eq!(claims.ops, Operations::new(&[Operation::Stop]).unwrap());
        assert_eq!(claims.reason, "Emergency maintenance");
        assert_eq!(claims.ticket.as_deref(), Some("INC-42"));

        // Debug output never contains the token string.
        assert!(!format!("{issued:?}").contains(issued.token.expose().as_str()));

        // Revoke -> revoked_pending_checkin -> device check-in confirms -> revoked.
        let revoked = h
            .service
            .revoke_token(
                h.tenant,
                issued.record.id,
                admin,
                Some("Resolved".to_owned()),
            )
            .await
            .unwrap();
        assert_eq!(revoked.status, TokenStatus::RevokedPendingCheckin);
        let pending = h
            .service
            .pending_revocations(h.tenant, h.device)
            .await
            .unwrap();
        assert_eq!(pending, vec![issued.record.nonce]);

        let confirmed = h
            .service
            .confirm_revocations(h.tenant, h.device, &pending)
            .await
            .unwrap();
        assert_eq!(confirmed, vec![issued.record.id]);
        assert!(
            h.service
                .pending_revocations(h.tenant, h.device)
                .await
                .unwrap()
                .is_empty()
        );

        let report = h.service.usage_report(h.tenant).await.unwrap();
        assert_eq!(report.revoked, 1);
        assert_eq!(report.audit_log.len(), 3);
    }

    #[tokio::test]
    async fn four_eyes_dual_approval_blocks_self_approval_and_signs_on_second_admin() {
        let h = harness(UnlockPolicy {
            require_ticket: true,
            dual_approval_ops: Operations::new(&[Operation::Uninstall]),
            stop_code_argon2: TEST_ARGON2,
            ..UnlockPolicy::default()
        });
        let admin_a = uuid(10);
        let admin_b = uuid(11);

        // Missing ticket rejected when require_ticket is enabled.
        assert_eq!(
            h.service
                .issue_token(IssueTokenRequest {
                    tenant: h.tenant,
                    device: h.device,
                    issuer: admin_a,
                    ops: Operations::new(&[Operation::Uninstall]).unwrap(),
                    reason: "Decommission".to_owned(),
                    ticket: None,
                    lifetime_secs: Some(3600),
                    single_use: true,
                })
                .await
                .unwrap_err(),
            UnlockError::TicketRequired
        );

        let IssueOutcome::PendingApproval(pending) = h
            .service
            .issue_token(IssueTokenRequest {
                tenant: h.tenant,
                device: h.device,
                issuer: admin_a,
                ops: Operations::new(&[Operation::Uninstall]).unwrap(),
                reason: "Decommission".to_owned(),
                ticket: Some("CHG-100".to_owned()),
                lifetime_secs: Some(3600),
                single_use: true,
            })
            .await
            .unwrap()
        else {
            panic!("expected pending approval");
        };
        assert_eq!(pending.status, TokenStatus::PendingApproval);

        // Self-approval is forbidden and audited.
        assert_eq!(
            h.service
                .approve_token(h.tenant, pending.id, admin_a)
                .await
                .unwrap_err(),
            UnlockError::SelfApprovalForbidden
        );

        // Different admin approves and releases the signed token.
        let approved = h
            .service
            .approve_token(h.tenant, pending.id, admin_b)
            .await
            .unwrap();
        assert_eq!(approved.record.status, TokenStatus::Active);
        assert_eq!(approved.record.approver, Some(admin_b));
        let decoded = UnlockToken::from_text(approved.token.expose()).unwrap();
        assert!(
            decoded
                .verify(&h.trust, h.device, h.tenant, now(), SkewTolerance::DEFAULT)
                .is_ok()
        );
    }

    #[tokio::test]
    async fn group_stop_code_and_daily_code_escrow_and_audit() {
        let h = harness(UnlockPolicy {
            stop_code_argon2: TEST_ARGON2,
            ..UnlockPolicy::default()
        });
        let group = uuid(20);
        let admin = uuid(10);

        let rec = h
            .service
            .set_group_stop_code(h.tenant, group, admin, "ProdGroup#99!")
            .await
            .unwrap();
        assert_eq!(rec.version, 1);
        assert_eq!(rec.hash.algorithm(), HashAlgorithm::Argon2id(TEST_ARGON2));
        assert!(rec.hash.verify("ProdGroup#99!"));
        assert!(
            h.service
                .verify_group_stop_code(h.tenant, group, "ProdGroup#99!")
                .await
                .unwrap()
        );
        assert!(
            !h.service
                .verify_group_stop_code(h.tenant, group, "WrongGroup#99!")
                .await
                .unwrap()
        );

        // Transparent upgrade on verify: a stored legacy PBKDF2 hash is
        // accepted and transparently re-hashed to Argon2id in storage.
        let legacy_group = uuid(21);
        let legacy_hash =
            SecretCodeHash::hash_with_iterations("LegacyCode#42", MIN_ITERATIONS).unwrap();
        h.service.store.rotate_group_stop_code(GroupStopCodeRecord {
            tenant: h.tenant,
            group_id: legacy_group,
            hash: legacy_hash,
            version: 0,
            rotated_at: now(),
            rotated_by: admin,
        });
        assert!(
            h.service
                .verify_group_stop_code(h.tenant, legacy_group, "LegacyCode#42")
                .await
                .unwrap()
        );
        let upgraded = h
            .service
            .store
            .get_group_stop_code(h.tenant, legacy_group)
            .unwrap();
        assert_eq!(
            upgraded.hash.algorithm(),
            HashAlgorithm::Argon2id(TEST_ARGON2)
        );
        assert!(upgraded.hash.verify("LegacyCode#42"));

        let summary = h
            .service
            .group_stop_code_summary(h.tenant, group)
            .await
            .unwrap();
        assert_eq!(summary.code, REDACTED_CODE);

        // Reading stop-code metadata with agent.stopcode.read returns hash
        // parameters only, never plaintext (#222).
        let detail = h
            .service
            .read_group_stop_code_metadata(h.tenant, group, admin)
            .await
            .unwrap();
        assert_eq!(detail.code, REDACTED_CODE);
        assert_eq!(detail.version, 1);
        assert_eq!(detail.hash_metadata.algorithm, SCHEME_ARGON2ID);
        assert_eq!(
            detail.hash_metadata.memory_kib,
            Some(TEST_ARGON2.memory_kib)
        );
        assert_eq!(detail.hash_metadata.iterations, TEST_ARGON2.iterations);
        assert_eq!(
            detail.hash_metadata.parallelism,
            Some(TEST_ARGON2.parallelism)
        );
        assert!(!format!("{detail:?}").contains("ProdGroup#99!"));

        // Multi-operation daily code requests are rejected because agents
        // verify a single operation bit at a time.
        let device_secret = h
            .service
            .enroll_device_daily_secret(h.tenant, h.device, admin)
            .await
            .unwrap();
        let multi_ops = Operations::new(&[Operation::Stop, Operation::Uninstall]).unwrap();
        assert!(matches!(
            h.service
                .view_daily_code(
                    h.tenant,
                    h.device,
                    admin,
                    multi_ops,
                    None,
                    "Multi-op rejected".to_owned(),
                    None,
                )
                .await,
            Err(UnlockError::InvalidRequest(_))
        ));

        // Server-derived single-op daily code matches device-side verification.
        let stop_ops = Operations::new(&[Operation::Stop]).unwrap();
        let (day, code) = h
            .service
            .view_daily_code(
                h.tenant,
                h.device,
                admin,
                stop_ops,
                None,
                "Air-gapped host recovery".to_owned(),
                Some("INC-900".to_owned()),
            )
            .await
            .unwrap();
        assert_eq!(
            DailyCode::verify(&device_secret, code.expose(), day, stop_ops, 0).unwrap(),
            day
        );

        let report = h.service.usage_report(h.tenant).await.unwrap();
        assert_eq!(report.stop_code_views, 1);
        assert_eq!(report.daily_code_views, 1);
    }

    #[tokio::test]
    async fn http_routes_enforce_scopes_redaction_and_four_eyes() {
        let h = harness(UnlockPolicy {
            dual_approval_ops: Operations::new(&[Operation::Uninstall]),
            stop_code_argon2: TEST_ARGON2,
            ..UnlockPolicy::default()
        });
        let admin_a = uuid(10).to_string();
        let admin_b = uuid(11).to_string();

        let issue_auth_a = bearer_as(&h.tokens, h.tenant, &admin_a, &[PERM_UNLOCK_ISSUE]);
        let approve_auth_a = bearer_as(&h.tokens, h.tenant, &admin_a, &[PERM_UNLOCK_APPROVE]);
        let approve_auth_b = bearer_as(&h.tokens, h.tenant, &admin_b, &[PERM_UNLOCK_APPROVE]);
        let audit_auth = bearer_as(&h.tokens, h.tenant, &admin_a, &[PERM_UNLOCK_AUDIT]);
        let stop_write_auth = bearer_as(&h.tokens, h.tenant, &admin_a, &[PERM_STOPCODE_WRITE]);
        let stop_read_auth = bearer_as(&h.tokens, h.tenant, &admin_a, &[PERM_STOPCODE_READ]);
        let daily_auth = bearer_as(&h.tokens, h.tenant, &admin_a, &[PERM_DAILYCODE_VIEW]);

        // Unauthenticated request gets 401.
        let resp = h
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/unlock-tokens")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Wrong scope gets 403.
        let resp = h
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/unlock-tokens")
                    .header(header::AUTHORIZATION, &issue_auth_a)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Empty `device_id` query parameter is rejected with 400 rather than
        // dropping the filter.
        let resp = h
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/unlock-tokens?device_id=")
                    .header(header::AUTHORIZATION, &audit_auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Issue Uninstall token as admin A -> 202 PendingApproval.
        let resp = h
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{}/unlock-tokens", h.device.0))
                    .header(header::AUTHORIZATION, &issue_auth_a)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"ops":["uninstall"],"reason":"Retire host","ticket":"CHG-7"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        let body = json_body(resp).await;
        let token_id = body["record"]["id"].as_str().unwrap().to_owned();
        assert!(body.get("token").is_none());

        // Same admin A using a second token (even with a forged header) is
        // blocked from self-approval -> 403.
        let resp = h
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/unlock-tokens/{token_id}/approve"))
                    .header(header::AUTHORIZATION, &approve_auth_a)
                    .header("x-palisade-actor-id", &admin_b)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Different authenticated admin B approves -> 200 with signed token
        // and Cache-Control: no-store.
        let resp = h
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/unlock-tokens/{token_id}/approve"))
                    .header(header::AUTHORIZATION, &approve_auth_b)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let body = json_body(resp).await;
        assert!(body["token"].as_str().is_some());

        // Requesting plaintext escrow is rejected fail-closed (#222).
        let group = uuid(30);
        let resp = h
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/groups/{group}/stop-code"))
                    .header(header::AUTHORIZATION, &stop_write_auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"code":"GroupSecret#42","escrow_for_reveal":true}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Set group stop code, read redacted, then read hash metadata with
        // agent.stopcode.read (API never returns plaintext, #222).
        let resp = h
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/groups/{group}/stop-code"))
                    .header(header::AUTHORIZATION, &stop_write_auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"code":"GroupSecret#42"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(json_body(resp).await["code"], REDACTED_CODE);

        let resp = h
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/groups/{group}/stop-code"))
                    .header(header::AUTHORIZATION, &audit_auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(json_body(resp).await["code"], REDACTED_CODE);

        let resp = h
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/groups/{group}/stop-code?reveal=true"))
                    .header(header::AUTHORIZATION, &stop_read_auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let detail = json_body(resp).await;
        assert_eq!(detail["code"], REDACTED_CODE);
        assert_eq!(detail["hash_metadata"]["algorithm"], SCHEME_ARGON2ID);
        assert!(!detail.to_string().contains("GroupSecret#42"));

        // Enroll daily secret and fetch daily code over HTTP.
        let _secret = h
            .service
            .enroll_device_daily_secret(h.tenant, h.device, uuid(10))
            .await
            .unwrap();
        let resp = h
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{}/daily-code", h.device.0))
                    .header(header::AUTHORIZATION, &daily_auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"ops":["stop"],"reason":"Offline recovery"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let daily_json = json_body(resp).await;
        assert_eq!(daily_json["day"], "2026-11-30");
        assert_eq!(daily_json["code"].as_str().unwrap().len(), 11);

        // Usage report reflects all activity.
        let resp = h
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/unlock-usage")
                    .header(header::AUTHORIZATION, &audit_auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let usage = json_body(resp).await;
        assert_eq!(usage["active"], 1);
        assert_eq!(usage["stop_code_views"], 1);
        assert_eq!(usage["daily_code_views"], 1);
    }

    #[tokio::test]
    async fn late_redemption_preserves_revocation_and_reusable_tokens_stay_revocable() {
        let h = harness(UnlockPolicy {
            stop_code_argon2: TEST_ARGON2,
            ..UnlockPolicy::default()
        });
        let admin = uuid(10);

        // 1. Single-use token: repeated redemption report is a no-op.
        let IssueOutcome::Issued(single) = h
            .service
            .issue_token(IssueTokenRequest {
                tenant: h.tenant,
                device: h.device,
                issuer: admin,
                ops: Operations::new(&[Operation::Stop]).unwrap(),
                reason: "Single-use test".to_owned(),
                ticket: None,
                lifetime_secs: Some(3600),
                single_use: true,
            })
            .await
            .unwrap()
        else {
            panic!("expected immediate issuance");
        };
        let first = h
            .service
            .record_token_used(h.tenant, h.device, &single.record.nonce)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.status, TokenStatus::Used);
        assert!(
            h.service
                .record_token_used(h.tenant, h.device, &single.record.nonce)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            h.service
                .revoke_token(h.tenant, single.record.id, admin, None)
                .await
                .unwrap_err(),
            UnlockError::InvalidState("unlock token was already redeemed")
        );

        // 2. Late redemption on a RevokedPendingCheckin token keeps its
        // revocation state and pending nonce.
        let IssueOutcome::Issued(rev_tok) = h
            .service
            .issue_token(IssueTokenRequest {
                tenant: h.tenant,
                device: h.device,
                issuer: admin,
                ops: Operations::new(&[Operation::Stop]).unwrap(),
                reason: "Late redemption test".to_owned(),
                ticket: None,
                lifetime_secs: Some(3600),
                single_use: true,
            })
            .await
            .unwrap()
        else {
            panic!("expected immediate issuance");
        };
        h.service
            .revoke_token(h.tenant, rev_tok.record.id, admin, None)
            .await
            .unwrap();
        let late = h
            .service
            .record_token_used(h.tenant, h.device, &rev_tok.record.nonce)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(late.status, TokenStatus::RevokedPendingCheckin);
        assert!(late.used_at.is_some());
        assert_eq!(
            h.service
                .pending_revocations(h.tenant, h.device)
                .await
                .unwrap(),
            vec![rev_tok.record.nonce]
        );

        // 3. Reusable diagnostics token stays revocable after first use.
        let IssueOutcome::Issued(reusable) = h
            .service
            .issue_token(IssueTokenRequest {
                tenant: h.tenant,
                device: h.device,
                issuer: admin,
                ops: Operations::new(&[Operation::Diagnostics]).unwrap(),
                reason: "Reusable diagnostics".to_owned(),
                ticket: None,
                lifetime_secs: Some(3600),
                single_use: false,
            })
            .await
            .unwrap()
        else {
            panic!("expected immediate issuance");
        };
        let used = h
            .service
            .record_token_used(h.tenant, h.device, &reusable.record.nonce)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(used.status, TokenStatus::Active);
        assert!(used.used_at.is_some());
        let revoked = h
            .service
            .revoke_token(h.tenant, reusable.record.id, admin, None)
            .await
            .unwrap();
        assert_eq!(revoked.status, TokenStatus::RevokedPendingCheckin);
    }

    #[tokio::test]
    async fn http_issue_includes_deterministic_qr_and_supports_lockout_reset_and_release() {
        let h = harness(UnlockPolicy::default());
        let bearer = h
            .tokens
            .issue(
                CreateTokenRequest {
                    tenant: h.tenant,
                    env: "test".to_owned(),
                    scopes: vec![PERM_UNLOCK_ISSUE.to_owned()],
                    description: "unlock-admin".to_owned(),
                    created_by: uuid(10).to_string(),
                    expires_at: None,
                },
                now(),
            )
            .unwrap()
            .token;

        // 1. Issue token -> response includes deterministic ASCII and Unicode QR codes.
        let req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/devices/{}/unlock-tokens", h.device.0))
            .header(header::AUTHORIZATION, format!("Bearer {}", bearer.expose()))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "ops": ["stop"],
                    "reason": "maintenance window",
                    "lifetime_secs": 3600,
                }))
                .unwrap(),
            ))
            .unwrap();
        let resp = h.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let token_text = v["token"].as_str().unwrap();
        let qr_ascii = v["qr_ascii"].as_str().unwrap();
        let qr_unicode = v["qr_unicode"].as_str().unwrap();
        let expected_qr = QrCode::encode_text(token_text).unwrap();
        assert_eq!(qr_ascii, expected_qr.render_ascii());
        assert_eq!(qr_unicode, expected_qr.render_unicode(false));

        // 2. Request remote CLI lockout reset -> queued and confirmed.
        let req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/devices/{}/cli-lockout-reset", h.device.0))
            .header(header::AUTHORIZATION, format!("Bearer {}", bearer.expose()))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "reason": "helpdesk verified user" })).unwrap(),
            ))
            .unwrap();
        let resp = h.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let reset_id: Uuid7 = v["reset_id"].as_str().unwrap().parse().unwrap();
        assert_eq!(
            h.service
                .pending_cli_lockout_reset(h.tenant, h.device)
                .await
                .unwrap(),
            Some(reset_id)
        );
        assert!(
            h.service
                .confirm_cli_lockout_reset(h.tenant, h.device, reset_id)
                .await
                .unwrap()
        );
        assert!(
            h.service
                .pending_cli_lockout_reset(h.tenant, h.device)
                .await
                .unwrap()
                .is_none()
        );

        // 3. Issue signed release command -> verifies offline against TrustSet and confirms.
        let req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/devices/{}/release", h.device.0))
            .header(header::AUTHORIZATION, format!("Bearer {}", bearer.expose()))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "reason": "laptop retired",
                    "lifetime_secs": 3600,
                }))
                .unwrap(),
            ))
            .unwrap();
        let resp = h.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let cmd_text = v["command"].as_str().unwrap();
        let parsed = ReleaseCommand::from_text(cmd_text).unwrap();
        let claims = parsed
            .verify(&h.trust, h.device, h.tenant, now(), SkewTolerance::DEFAULT)
            .unwrap();
        assert_eq!(claims.reason, "laptop retired");
        let queued = h
            .service
            .pending_release_command(h.tenant, h.device)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(queued, parsed.encode());
        assert!(
            h.service
                .confirm_release_command(h.tenant, h.device, &claims.nonce)
                .await
                .unwrap()
        );
        assert!(
            h.service
                .pending_release_command(h.tenant, h.device)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn release_command_enforces_ticket_and_dual_approval_and_blocks_self_approval() {
        let h = harness(UnlockPolicy {
            require_ticket: true,
            dual_approval_ops: Operations::new(&[Operation::Uninstall]),
            stop_code_argon2: TEST_ARGON2,
            ..UnlockPolicy::default()
        });
        let issue_tok = h
            .tokens
            .issue(
                CreateTokenRequest {
                    tenant: h.tenant,
                    env: "test".to_owned(),
                    scopes: vec![PERM_UNLOCK_ISSUE.to_owned(), PERM_UNLOCK_APPROVE.to_owned()],
                    description: "issuer-admin".to_owned(),
                    created_by: uuid(10).to_string(),
                    expires_at: None,
                },
                now(),
            )
            .unwrap()
            .token;
        let approve_tok = h
            .tokens
            .issue(
                CreateTokenRequest {
                    tenant: h.tenant,
                    env: "test".to_owned(),
                    scopes: vec![PERM_UNLOCK_APPROVE.to_owned()],
                    description: "approver-admin".to_owned(),
                    created_by: uuid(11).to_string(),
                    expires_at: None,
                },
                now(),
            )
            .unwrap()
            .token;
        let other_tenant_tok = h
            .tokens
            .issue(
                CreateTokenRequest {
                    tenant: TenantId(uuid(99)),
                    env: "test".to_owned(),
                    scopes: vec![PERM_UNLOCK_APPROVE.to_owned()],
                    description: "other-tenant-approver".to_owned(),
                    created_by: uuid(12).to_string(),
                    expires_at: None,
                },
                now(),
            )
            .unwrap()
            .token;

        // 1. Legacy 5-arg `issue_release_command` never bypasses ticket/dual-approval.
        assert_eq!(
            h.service
                .issue_release_command(
                    h.tenant,
                    h.device,
                    uuid(10),
                    "bypass attempt".to_owned(),
                    Some(3600),
                )
                .await
                .unwrap_err(),
            UnlockError::TicketRequired
        );
        let h_dual_only = harness(UnlockPolicy {
            require_ticket: false,
            dual_approval_ops: Operations::new(&[Operation::Uninstall]),
            stop_code_argon2: TEST_ARGON2,
            ..UnlockPolicy::default()
        });
        assert!(matches!(
            h_dual_only
                .service
                .issue_release_command(
                    h_dual_only.tenant,
                    h_dual_only.device,
                    uuid(10),
                    "bypass attempt".to_owned(),
                    Some(3600),
                )
                .await,
            Err(UnlockError::InvalidState(_))
        ));

        // 2. HTTP release without required ticket -> 400 Bad Request, nothing queued.
        let missing_ticket = h
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{}/release", h.device.0))
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", issue_tok.expose()),
                    )
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "reason": "laptop retired",
                            "lifetime_secs": 3600,
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_ticket.status(), StatusCode::BAD_REQUEST);
        assert!(
            h.service
                .pending_release_command(h.tenant, h.device)
                .await
                .unwrap()
                .is_none()
        );

        // 3. HTTP release with ticket under dual approval -> 202 PendingApproval, nothing signed yet.
        let pending_resp = h
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{}/release", h.device.0))
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", issue_tok.expose()),
                    )
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "reason": "laptop retired",
                            "ticket": "CHG-9001",
                            "lifetime_secs": 3600,
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pending_resp.status(), StatusCode::ACCEPTED);
        let pending_json = json_body(pending_resp).await;
        assert_eq!(pending_json["record"]["status"], "pending_approval");
        assert_eq!(pending_json["record"]["ticket"], "CHG-9001");
        let release_id = pending_json["record"]["id"].as_str().unwrap().to_owned();
        assert!(
            h.service
                .pending_release_command(h.tenant, h.device)
                .await
                .unwrap()
                .is_none(),
            "no release command may be signed or queued before second-admin approval"
        );

        // 4. Self-approval by the same admin -> 403 Forbidden + audit denial.
        let self_approve = h
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/releases/{release_id}/approve"))
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", issue_tok.expose()),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(self_approve.status(), StatusCode::FORBIDDEN);
        assert!(
            h.service
                .pending_release_command(h.tenant, h.device)
                .await
                .unwrap()
                .is_none()
        );

        // 5. Cross-tenant approval -> 404 Not Found.
        let cross_tenant = h
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/releases/{release_id}/approve"))
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", other_tenant_tok.expose()),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_tenant.status(), StatusCode::NOT_FOUND);

        // 6. Distinct second admin approves -> 200 OK, no-store, valid signed ReleaseCommand queued.
        let approved_resp = h
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/releases/{release_id}/approve"))
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", approve_tok.expose()),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(approved_resp.status(), StatusCode::OK);
        assert_eq!(
            approved_resp
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let approved_json = json_body(approved_resp).await;
        let parsed = ReleaseCommand::from_text(approved_json["command"].as_str().unwrap()).unwrap();
        let claims = parsed
            .verify(&h.trust, h.device, h.tenant, now(), SkewTolerance::DEFAULT)
            .unwrap();
        assert_eq!(claims.reason, "laptop retired");
        let queued = h
            .service
            .pending_release_command(h.tenant, h.device)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(queued, parsed.encode());

        // 7. Re-approving the already-approved release -> 409 Conflict.
        let replay = h
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/releases/{release_id}/approve"))
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", approve_tok.expose()),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::CONFLICT);

        // Audit trail records request, self-approval denial, and issuance with ticket.
        let report = h.service.usage_report(h.tenant).await.unwrap();
        assert!(report.audit_log.iter().any(|e| {
            e.action == UnlockAuditAction::TokenSelfApprovalDenied
                && e.ticket.as_deref() == Some("CHG-9001")
        }));
        assert!(report.audit_log.iter().any(|e| {
            e.action == UnlockAuditAction::DeviceReleaseIssued
                && e.ticket.as_deref() == Some("CHG-9001")
        }));
    }

    #[tokio::test]
    async fn daily_code_rejects_days_outside_today_plus_minus_one_utc_day() {
        let h = harness(UnlockPolicy {
            stop_code_argon2: TEST_ARGON2,
            ..UnlockPolicy::default()
        });
        let daily_tok = h
            .tokens
            .issue(
                CreateTokenRequest {
                    tenant: h.tenant,
                    env: "test".to_owned(),
                    scopes: vec![PERM_DAILYCODE_VIEW.to_owned()],
                    description: "daily-viewer".to_owned(),
                    created_by: uuid(10).to_string(),
                    expires_at: None,
                },
                now(),
            )
            .unwrap()
            .token;
        let _secret = h
            .service
            .enroll_device_daily_secret(h.tenant, h.device, uuid(10))
            .await
            .unwrap();

        // Clock is 2026-11-30T12:00:00Z -> yesterday, today, tomorrow all succeed.
        for allowed_day in ["2026-11-29", "2026-11-30", "2026-12-01"] {
            let resp = h
                .router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/api/v1/devices/{}/daily-code", h.device.0))
                        .header(
                            header::AUTHORIZATION,
                            format!("Bearer {}", daily_tok.expose()),
                        )
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "ops": ["stop"],
                                "reason": "Offline recovery",
                                "day": allowed_day,
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "day {allowed_day}");
        }

        let views_before = h
            .service
            .usage_report(h.tenant)
            .await
            .unwrap()
            .daily_code_views;
        assert_eq!(views_before, 3);

        // Outside today +/- 1 UTC day -> 400 Bad Request, no audit view logged.
        for blocked_day in ["2026-11-28", "2026-12-02", "2030-01-01", "2020-01-01"] {
            let resp = h
                .router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/api/v1/devices/{}/daily-code", h.device.0))
                        .header(
                            header::AUTHORIZATION,
                            format!("Bearer {}", daily_tok.expose()),
                        )
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "ops": ["stop"],
                                "reason": "Harvesting future daily codes",
                                "day": blocked_day,
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "day {blocked_day}");
        }
        assert_eq!(
            h.service
                .usage_report(h.tenant)
                .await
                .unwrap()
                .daily_code_views,
            views_before
        );
    }

    #[tokio::test]
    async fn group_stop_code_argon2_offloads_to_blocking_pool_concurrently() {
        let h = harness(UnlockPolicy {
            stop_code_argon2: TEST_ARGON2,
            ..UnlockPolicy::default()
        });
        let mut set_handles = Vec::new();
        for idx in 1u8..=4 {
            let svc = Arc::clone(&h.service);
            let tenant = h.tenant;
            let group_id = uuid(40 + idx);
            set_handles.push(tokio::spawn(async move {
                svc.set_group_stop_code(tenant, group_id, uuid(10), &format!("StopCode#{idx:02}!!"))
                    .await
            }));
        }
        for handle in set_handles {
            handle.await.unwrap().unwrap();
        }
        let mut verify_handles = Vec::new();
        for idx in 1u8..=4 {
            let svc = Arc::clone(&h.service);
            let tenant = h.tenant;
            let group_id = uuid(40 + idx);
            verify_handles.push(tokio::spawn(async move {
                let good = svc
                    .verify_group_stop_code(tenant, group_id, &format!("StopCode#{idx:02}!!"))
                    .await
                    .unwrap();
                let bad = svc
                    .verify_group_stop_code(tenant, group_id, "WrongStopCode#99!!")
                    .await
                    .unwrap();
                (good, bad)
            }));
        }
        for handle in verify_handles {
            let (good, bad) = handle.await.unwrap();
            assert!(good);
            assert!(!bad);
        }
    }

    #[test]
    fn id_for_copies_raw_sha256_bytes_for_full_uuid_entropy() {
        let a = id_for("palisade-admin-principal-v1\x00tenant-a\x00alice").unwrap();
        let a2 = id_for("palisade-admin-principal-v1\x00tenant-a\x00alice").unwrap();
        let b = id_for("palisade-admin-principal-v1\x00tenant-a\x00bob").unwrap();
        assert_eq!(a, a2);
        assert_ne!(a, b);
        let bytes = a.as_bytes();
        // Verify version 7 and RFC 4122 variant bits are set.
        assert_eq!(bytes[6] >> 4, 0x7);
        assert_eq!(bytes[8] >> 6, 0b10);
        // Across a handful of inputs, raw SHA-256 bytes span outside ASCII hex
        // characters ('0'..='9' | 'a'..='f'), proving full byte-level entropy.
        let saw_non_ascii_hex = (0..16).any(|i| {
            let id = id_for(&format!("key-{i}")).unwrap();
            id.as_bytes()
                .iter()
                .any(|&byte| !matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        });
        assert!(saw_non_ascii_hex);
    }

    #[tokio::test]
    async fn four_eyes_release_request_survives_restart_on_shared_store_and_rolls_back_sign_error()
    {
        let mut signer = SoftwareSigner::new();
        let kid = signer
            .generate(KeyPurpose::UnlockToken, SignatureAlgorithm::EcdsaP384Sha384)
            .unwrap();
        let wrong_kid = Kid::from_bytes([0xee; 16]);
        let signer: Arc<dyn Signer + Send + Sync> = Arc::new(signer);
        let kek: Arc<dyn KekProvider> = Arc::new(
            SoftwareKekProvider::new(KekId::new("test-kek").unwrap(), &[0x24u8; 32]).unwrap(),
        );
        let store: Arc<dyn UnlockStore> = Arc::new(MemoryUnlockStore::default());
        let clock: Arc<dyn Clock + Send + Sync> = Arc::new(FixedClock(now()));
        let policy = UnlockPolicy {
            require_ticket: true,
            dual_approval_ops: Some(Operations::new(&[Operation::Uninstall]).unwrap()),
            stop_code_argon2: TEST_ARGON2,
            ..UnlockPolicy::default()
        };

        let tenant_a = TenantId(uuid(1));
        let tenant_b = TenantId(uuid(2));
        let device = HostId(uuid(3));
        let admin_a = uuid(10);
        let admin_b = uuid(11);

        // Instance 1 creates the four-eyes pending release request.
        let svc1 = UnlockService::new(
            Arc::clone(&signer),
            kid,
            Arc::clone(&kek),
            Arc::clone(&store),
            Arc::clone(&clock),
            policy,
        );
        let pending = match svc1
            .request_release_command(
                tenant_a,
                device,
                admin_a,
                "retire host".to_owned(),
                Some("CHG-8001".to_owned()),
                Some(3600),
            )
            .await
            .unwrap()
        {
            ReleaseOutcome::PendingApproval(rec) => rec,
            ReleaseOutcome::Issued(_) => panic!("expected pending approval"),
        };
        drop(svc1);

        // Instance 2 (simulating restart or HA replica) sees the persisted request.
        let svc2 = UnlockService::new(
            Arc::clone(&signer),
            kid,
            Arc::clone(&kek),
            Arc::clone(&store),
            Arc::clone(&clock),
            policy,
        );
        assert_eq!(
            svc2.pending_release_request(tenant_a, pending.id)
                .await
                .unwrap()
                .as_ref()
                .map(|r| r.status),
            Some(TokenStatus::PendingApproval)
        );
        assert!(
            svc2.pending_release_request(tenant_b, pending.id)
                .await
                .unwrap()
                .is_none()
        );

        // Self-approval is refused and audited, leaving request pending.
        assert_eq!(
            svc2.approve_release_command(tenant_a, pending.id, admin_a)
                .await,
            Err(UnlockError::SelfApprovalForbidden)
        );
        assert_eq!(
            svc2.pending_release_request(tenant_a, pending.id)
                .await
                .unwrap()
                .unwrap()
                .status,
            TokenStatus::PendingApproval
        );

        // Signing failure during approval leaves request pending and queues nothing.
        let broken_svc = UnlockService::new(
            Arc::clone(&signer),
            wrong_kid,
            Arc::clone(&kek),
            Arc::clone(&store),
            Arc::clone(&clock),
            policy,
        );
        assert!(matches!(
            broken_svc
                .approve_release_command(tenant_a, pending.id, admin_b)
                .await,
            Err(UnlockError::Crypto(_))
        ));
        assert_eq!(
            svc2.pending_release_request(tenant_a, pending.id)
                .await
                .unwrap()
                .unwrap()
                .status,
            TokenStatus::PendingApproval
        );
        assert!(
            svc2.pending_release_command(tenant_a, device)
                .await
                .unwrap()
                .is_none()
        );

        // Distinct second admin approves on Instance 2 -> active, queued, audited.
        let issued = svc2
            .approve_release_command(tenant_a, pending.id, admin_b)
            .await
            .unwrap();
        assert_eq!(
            svc2.pending_release_command(tenant_a, device)
                .await
                .unwrap(),
            Some(issued.command_bytes)
        );
        let updated = svc2
            .pending_release_request(tenant_a, pending.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(updated.status, TokenStatus::Active);
        assert_eq!(updated.approver, Some(admin_b));

        // Second approval attempt conflicts.
        assert!(matches!(
            svc2.approve_release_command(tenant_a, pending.id, admin_b)
                .await,
            Err(UnlockError::InvalidState(_))
        ));

        let report = svc2.usage_report(tenant_a).await.unwrap();
        assert!(
            report
                .audit_log
                .iter()
                .any(|e| e.action == UnlockAuditAction::TokenApprovalRequested)
        );
        assert!(
            report
                .audit_log
                .iter()
                .any(|e| e.action == UnlockAuditAction::TokenSelfApprovalDenied)
        );
        assert!(
            report
                .audit_log
                .iter()
                .any(|e| e.action == UnlockAuditAction::DeviceReleaseIssued
                    && e.token_id.as_deref() == Some(&pending.id.to_string()))
        );
    }
}
