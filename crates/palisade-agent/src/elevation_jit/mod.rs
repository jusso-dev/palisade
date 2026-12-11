//! Agent-side JIT per-process elevation grant verification, arm-and-trigger
//! runtime, delayed-start countdown, virtual-rule evaluation, and opt-in
//! session-admin / ephemeral-account compatibility runtimes (#158).
//!
//! - [`armed`]: verified grant cache, Ed25519 signature validation (rejects
//!   forged or tampered cache entries), deny-always-wins precedence below
//!   explicit `block_elevation` / `drop_admin` rules, `Once` local use
//!   consumption with check-in reconciliation, launch window vs process
//!   lifetime separation, separate elevation vs execution expiry,
//!   arm-and-trigger firing, delayed-start `StartNow`, T-5m/T-1m warnings,
//!   and immediate `High`-risk revocation with `kill_on_revoke`.
//! - [`session_compat`]: opt-in (disabled by default) compatibility runtimes
//!   hard-stamped `e8_compliant = false` in every grant and event:
//!   - Session-wide temporary admin with tamper-protected MAC-chained
//!     journal, 60-second watchdog, crash-recovery reconciliation,
//!     privileged-group protection (`ActorOracle`) & tamper-guard enforcement,
//!     forced teardown, and cleanup-failure alerting.
//!   - One-time ephemeral local admin account with `>= 32`-char complex
//!     zeroized password, per-file-only restriction, user attribution,
//!     automatic disable + delete, and startup orphan sweep.

#![forbid(unsafe_code)]

pub mod armed;
pub mod session_compat;

#[cfg(test)]
mod tests;

use std::fmt;
use std::sync::{Mutex, PoisonError};

use palisade_proto::pki::{Domain, PublicKey, SignatureAlgorithm};
use serde::{Deserialize, Serialize};

/// Lifecycle state of a cached JIT elevation grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantStatus {
    /// Pending approval on the server (never executable on the agent).
    Pending,
    /// Approved with delayed-start window waiting for `StartNow`.
    Approved,
    /// Armed for arm-and-trigger; activates on hash-pinned target re-run.
    Armed,
    /// Active within its launch window.
    Active,
    /// Launch window elapsed after at least one use.
    Expired,
    /// Window elapsed with zero uses.
    ExpiredUnused,
    /// Revoked by admin or device risk escalation.
    Revoked,
    /// All permitted uses (e.g., `Once`) consumed.
    Consumed,
    /// Rejected by an administrator.
    Rejected,
}

impl GrantStatus {
    /// Whether this status is terminal.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Expired | Self::ExpiredUnused | Self::Revoked | Self::Consumed | Self::Rejected
        )
    }
}

/// Device scope of a cached JIT grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GrantScopeDevice {
    /// Single enrolled device.
    Device {
        /// Enrolled device ID.
        device_id: String,
    },
    /// Computer group scope.
    DeviceGroup {
        /// Group ID.
        group_id: String,
    },
    /// Tenant-wide scope.
    Tenant,
}

/// Target matcher carried by a signed JIT grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GrantTarget {
    /// Exact SHA-256 content hash matcher.
    Hash {
        /// Lowercase 64-char hex SHA-256.
        sha256: String,
        /// Optional informational file name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        file_name: Option<String>,
    },
    /// Publisher + product (+ optional version range) matcher.
    PublisherProduct {
        /// Code-signing publisher subject.
        publisher: String,
        /// Product name.
        product: String,
        /// Optional minimum version.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_version: Option<String>,
        /// Optional maximum version.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_version: Option<String>,
    },
    /// Curated catalogue administrative task.
    CatalogueAdminTask {
        /// Task identifier.
        task_id: String,
        /// Optional pinned SHA-256.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha256: Option<String>,
    },
    /// Time-boxed multi-matcher `bulk_grant`.
    Bulk {
        /// Concrete matchers.
        matchers: Vec<GrantTarget>,
    },
    /// Path-only matcher (always rejected on the agent as well as the server).
    PathOnly {
        /// Disallowed path string.
        path: String,
    },
}

impl GrantTarget {
    /// Returns `true` if this target or any child matcher is path-only.
    #[must_use]
    pub fn contains_path_only(&self) -> bool {
        match self {
            Self::PathOnly { .. } => true,
            Self::Bulk { matchers } => matchers.iter().any(Self::contains_path_only),
            Self::Hash { .. } | Self::PublisherProduct { .. } | Self::CatalogueAdminTask { .. } => {
                false
            }
        }
    }

    /// Returns `true` if this target is a single-application matcher (required
    /// for ephemeral one-time admin accounts).
    #[must_use]
    pub const fn is_single_file_or_app(&self) -> bool {
        matches!(
            self,
            Self::Hash { .. } | Self::PublisherProduct { .. } | Self::CatalogueAdminTask { .. }
        )
    }

    /// Evaluates whether `candidate` satisfies this matcher.
    #[must_use]
    pub fn matches(&self, candidate: &LaunchCandidate) -> bool {
        match self {
            Self::PathOnly { .. } => false,
            Self::Hash { sha256, .. } => candidate.file_sha256.eq_ignore_ascii_case(sha256),
            Self::PublisherProduct {
                publisher,
                product,
                min_version,
                max_version,
            } => {
                let pub_ok = candidate
                    .publisher
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case(publisher));
                let prod_ok = candidate
                    .product
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case(product));
                if !pub_ok || !prod_ok {
                    return false;
                }
                if let Some(min_v) = min_version.as_deref()
                    && candidate
                        .version
                        .as_deref()
                        .is_none_or(|v| compare_dotted_version(v, min_v).is_lt())
                {
                    return false;
                }
                if let Some(max_v) = max_version.as_deref()
                    && candidate
                        .version
                        .as_deref()
                        .is_none_or(|v| compare_dotted_version(v, max_v).is_gt())
                {
                    return false;
                }
                true
            }
            Self::CatalogueAdminTask { task_id, sha256 } => {
                let id_ok = candidate
                    .task_id
                    .as_deref()
                    .is_some_and(|t| t == task_id.as_str());
                let hash_ok = sha256
                    .as_deref()
                    .is_none_or(|h| candidate.file_sha256.eq_ignore_ascii_case(h));
                id_ok && hash_ok
            }
            Self::Bulk { matchers } => matchers.iter().any(|m| m.matches(candidate)),
        }
    }
}

fn compare_dotted_version(a: &str, b: &str) -> std::cmp::Ordering {
    let parse = |s: &str| -> Vec<u64> {
        s.split('.')
            .map(|part| part.parse::<u64>().unwrap_or(0))
            .collect()
    };
    let va = parse(a);
    let vb = parse(b);
    let max_len = va.len().max(vb.len());
    for i in 0..max_len {
        let la = va.get(i).copied().unwrap_or(0);
        let rb = vb.get(i).copied().unwrap_or(0);
        match la.cmp(&rb) {
            std::cmp::Ordering::Equal => {}
            ord => return ord,
        }
    }
    std::cmp::Ordering::Equal
}

/// Token privilege profile granted to the elevated process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenProfile {
    /// Least-privilege elevated token (default).
    #[default]
    ReducedAdmin,
    /// Full local administrator token.
    FullAdmin,
}

/// Child-process elevation inheritance policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChildProcessPolicy {
    /// Re-evaluate every child process against policy (default).
    #[default]
    Reevaluate,
    /// Children inherit elevation.
    Inherit,
    /// Drop elevation on child processes.
    DenyElevated,
}

/// Permitted launch use limit for a grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GrantUses {
    /// Single launch only.
    Once,
    /// Unlimited launches within the launch window.
    Unlimited,
    /// Bounded launch count.
    Limited {
        /// Maximum number of launches.
        max_uses: u32,
    },
}

/// Provenance of a cached grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantSource {
    /// Approval workflow.
    Approval,
    /// Proactive admin grant.
    AdminProactive,
    /// Self-service rule with reason.
    SelfServiceRule,
    /// Threshold auto-approval.
    AutoApproval,
    /// Challenge/response offline grant.
    ChallengeResponse,
    /// Multi-matcher `bulk_grant`.
    BulkGrant,
}

/// Arm-and-trigger parameters carried in a signed grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmConfig {
    /// Arm window in seconds (`1h..=30d`, default `7d`).
    pub arm_window_secs: u64,
    /// Active elevation window once triggered (default `1h`).
    pub active_duration_secs: u64,
    /// Hash-pinned lowercase SHA-256 digest.
    pub pinned_sha256: String,
    /// UTC seconds when armed.
    pub armed_at: i64,
    /// UTC seconds when arm window expires.
    pub arm_expires_at: i64,
    /// UTC seconds when triggered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triggered_at: Option<i64>,
}

/// Delayed-start parameters carried in a signed grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelayedStartConfig {
    /// Start window in seconds (`1h..=24h`).
    pub start_window_secs: u64,
    /// Active launch duration once started.
    pub active_duration_secs: u64,
    /// UTC seconds when approved.
    pub approved_at: i64,
    /// UTC seconds by which `StartNow` must be triggered.
    pub start_deadline: i64,
    /// UTC seconds when started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<i64>,
}

/// Expiry bounds separating launch window, process lifetime, and execution
/// permit expiry (#158).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpiryModel {
    /// Launch window start (UTC seconds).
    pub launch_window_not_before: i64,
    /// Launch window end (UTC seconds). Does not kill already-running
    /// processes unless `run_duration_limit_secs` is set.
    pub launch_window_not_after: i64,
    /// Separate execution permit expiry (UTC seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_not_after: Option<i64>,
    /// Optional hard limit on running process tree lifetime in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_duration_limit_secs: Option<u64>,
    /// Warning lead times in seconds (default `[300, 60]`).
    pub warn_before_expiry_secs: Vec<u64>,
}

/// Server policy-signing Ed25519 signature attached to a grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantSignature {
    /// Policy-signing key ID (hex).
    pub kid: String,
    /// Signature algorithm (`"ed25519"`).
    pub algorithm: String,
    /// Hex-encoded Ed25519 signature bytes.
    pub signature_hex: String,
}

/// Signed JIT elevation grant cached on the endpoint agent (#158).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentGrant {
    /// Grant UUID.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Lifecycle status.
    pub status: GrantStatus,
    /// Target user SID.
    pub scope_user: String,
    /// Device, group, or tenant scope.
    pub scope_device: GrantScopeDevice,
    /// Concrete executable matcher.
    pub target: GrantTarget,
    /// Granted token profile.
    pub token_profile: TokenProfile,
    /// Child-process policy.
    pub children: ChildProcessPolicy,
    /// Launch use count policy.
    pub uses: GrantUses,
    /// Uses recorded so far.
    pub use_count: u32,
    /// Launch, execution, and process-lifetime expiry parameters.
    pub expiry: ExpiryModel,
    /// Optional arm-and-trigger configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arm: Option<ArmConfig>,
    /// Optional delayed-start configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delayed_start: Option<DelayedStartConfig>,
    /// Grant provenance.
    pub source: GrantSource,
    /// Kill running elevated process trees on revocation.
    pub kill_on_revoke: bool,
    /// Essential Eight compliance flag (`true` for per-process grants).
    pub e8_compliant: bool,
    /// Creation timestamp (UTC seconds).
    pub created_at: i64,
    /// Server policy-signing signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<GrantSignature>,
}

/// Canonical payload signed by the server's policy-signing key and verified
/// by the agent before admitting a grant into the cache.
#[must_use]
pub fn canonical_grant_payload(grant: &AgentGrant) -> Vec<u8> {
    let payload = serde_json::json!({
        "v": 1,
        "id": grant.id,
        "tenant_id": grant.tenant_id,
        "status": grant.status,
        "scope_user": grant.scope_user,
        "scope_device": grant.scope_device,
        "target": grant.target,
        "token_profile": grant.token_profile,
        "children": grant.children,
        "uses": grant.uses,
        "expiry": grant.expiry,
        "arm": grant.arm,
        "delayed_start": grant.delayed_start,
        "source": grant.source,
        "kill_on_revoke": grant.kill_on_revoke,
        "e8_compliant": grant.e8_compliant,
        "created_at": grant.created_at,
    });
    let mut bytes = b"palisade.elevation.grant.v1\0".to_vec();
    bytes.extend_from_slice(payload.to_string().as_bytes());
    bytes
}

/// Verifies `grant.signature` against the trusted policy-signing `public_key`.
#[must_use]
pub fn verify_grant_signature(grant: &AgentGrant, public_key: &PublicKey) -> bool {
    let Some(sig) = &grant.signature else {
        return false;
    };
    if sig.algorithm != "ed25519" {
        return false;
    }
    let Some(sig_bytes) = decode_hex(&sig.signature_hex) else {
        return false;
    };
    let payload = canonical_grant_payload(grant);
    public_key.verify(
        SignatureAlgorithm::Ed25519,
        Domain::Policy,
        &payload,
        &sig_bytes,
    )
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        let byte = u8::from_str_radix(hex.get(i..i + 2)?, 16).ok()?;
        out.push(byte);
    }
    Some(out)
}

/// Explicit policy rule verdict evaluated before virtual JIT grants (#158).
///
/// `BlockElevation` and `DropAdmin` always override any JIT grant (deny wins).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExplicitRuleVerdict {
    /// Explicit deny of elevation — always wins over JIT grants.
    BlockElevation,
    /// Explicit admin-drop rule — always wins over JIT grants.
    DropAdmin,
    /// No explicit deny rule matched.
    Unmatched,
}

/// Process launch candidate evaluated against cached JIT grants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchCandidate {
    /// Requesting user SID.
    pub user_sid: String,
    /// Current enrolled device ID.
    pub device_id: String,
    /// Optional computer group IDs this device belongs to.
    pub group_ids: Vec<String>,
    /// Lowercase SHA-256 hex digest of the binary being launched.
    pub file_sha256: String,
    /// Verified Authenticode publisher, if signed.
    pub publisher: Option<String>,
    /// Verified PE product name, if present.
    pub product: Option<String>,
    /// Verified PE version string, if present.
    pub version: Option<String>,
    /// Catalogue admin task ID, if invoked from the self-service catalogue.
    pub task_id: Option<String>,
    /// Process ID assigned to the launched process (for `kill_on_revoke` and
    /// `run_duration_limit_secs`).
    pub pid: u32,
}

/// Reason a candidate launch was not elevated by a JIT grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoGrantReason {
    /// No matching grant exists in the cache.
    NoMatchingGrant,
    /// Matching grant is still awaiting `StartNow` in its delayed-start window.
    DelayedStartNotStarted,
    /// Matching grant has been consumed (e.g., `Once` already used).
    Consumed,
    /// Matching grant's launch or arm window has expired.
    Expired,
    /// Matching grant has been revoked.
    Revoked,
}

/// Result of evaluating a launch candidate against explicit deny rules and
/// cached JIT grants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LaunchDecision {
    /// Launch through the elevation broker with `launch_source = "jit_grant"`.
    Elevate {
        /// Grant ID authorising elevation.
        grant_id: String,
        /// Granted token profile.
        token_profile: TokenProfile,
        /// Child-process inheritance policy.
        children: ChildProcessPolicy,
        /// Always `"jit_grant"`.
        launch_source: &'static str,
        /// Whether this launch fired an `Armed` grant.
        triggered_armed: bool,
        /// Whether execution itself is permitted under separate execution expiry.
        execution_permitted: bool,
    },
    /// Blocked by an explicit `block_elevation` / `drop_admin` rule.
    DeniedByExplicitRule {
        /// The explicit rule that took precedence.
        rule: ExplicitRuleVerdict,
    },
    /// No active grant authorised elevation.
    NotElevated {
        /// Why elevation was not granted.
        reason: NoGrantReason,
        /// Whether execution without elevation is still permitted under a
        /// separate execution expiry.
        execution_permitted: bool,
    },
}

/// Use-counter report queued for server check-in reconciliation (#158).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantUseReport {
    /// Grant ID.
    pub grant_id: String,
    /// Cumulative uses recorded locally.
    pub use_count: u32,
    /// Updated grant status on the agent (`Active`, `Consumed`, `ExpiredUnused`, etc.).
    pub status: GrantStatus,
    /// UTC timestamp of the report.
    pub reported_at: i64,
}

/// Expiry warning emitted to the user tray toast (T-5m / T-1m) with an
/// `"End now"` button (#158).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpiryWarningNotice {
    /// Grant ID approaching expiry.
    pub grant_id: String,
    /// Target user SID.
    pub user_sid: String,
    /// Threshold in seconds (e.g., `300` for T-5m, `60` for T-1m).
    pub threshold_secs: u64,
    /// Remaining seconds until expiry.
    pub remaining_secs: u64,
    /// Always `true`: user can click `"End now"`.
    pub end_now_available: bool,
    /// UTC timestamp when emitted.
    pub emitted_at: i64,
}

/// Errors returned by agent JIT grant cache operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrantCacheError {
    /// Grant signature is missing or failed Ed25519 verification (forged/tampered).
    InvalidSignature,
    /// Path-only targets are disallowed.
    PathOnlyTargetDisallowed,
    /// Grant not found in cache.
    NotFound,
    /// Grant is in the wrong state for the requested operation.
    InvalidState(GrantStatus),
    /// Delayed-start or arm window has expired.
    WindowExpired,
}

impl fmt::Display for GrantCacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSignature => write!(f, "grant signature verification failed"),
            Self::PathOnlyTargetDisallowed => {
                write!(f, "path-only elevation grant targets are disallowed")
            }
            Self::NotFound => write!(f, "grant not found in agent cache"),
            Self::InvalidState(st) => write!(f, "invalid grant state {st:?}"),
            Self::WindowExpired => write!(f, "grant window expired"),
        }
    }
}

impl std::error::Error for GrantCacheError {}

/// OS seam for terminating elevated process trees on `kill_on_revoke` or
/// `run_duration_limit_secs` expiry.
pub trait ProcessTreeKiller: Send + Sync {
    /// Terminates the process tree rooted at `pid`. Returns `true` if killed.
    fn kill_tree(&self, pid: u32, reason: &str) -> bool;
}

/// In-memory [`ProcessTreeKiller`] for deterministic cross-platform tests.
#[derive(Debug, Default)]
pub struct MockProcessKiller {
    killed: Mutex<Vec<(u32, String)>>,
}

impl MockProcessKiller {
    /// Returns all `(pid, reason)` kills recorded so far.
    #[must_use]
    pub fn killed(&self) -> Vec<(u32, String)> {
        self.killed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl ProcessTreeKiller for MockProcessKiller {
    fn kill_tree(&self, pid: u32, reason: &str) -> bool {
        self.killed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((pid, reason.to_owned()));
        true
    }
}
