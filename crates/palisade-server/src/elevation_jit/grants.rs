//! Per-process JIT elevation grants, lifecycle transitions, signing, and
//! validation (#158).
//!
//! Implements:
//! - Strict grant lifecycle:
//!   `Pending -> Approved -> Armed -> Active -> Expired | ExpiredUnused | Revoked | Consumed`
//!   (plus `Pending -> Rejected`).
//! - Duration choices: `Once`, `1..=24` hours, `1..=30` days, `1..=12` months,
//!   standard minute presets (`15`, `30`, `60`), and custom durations bounded
//!   by the tenant's `max_grant_duration_secs` (default 30 days).
//! - Launch window vs process lifetime separation (`launch_window_not_after`
//!   governs launches; already-running processes continue unless
//!   `run_duration_limit_secs` or `kill_on_revoke` applies).
//! - Separate elevation expiry vs execution permit expiry (`execution_not_after`).
//! - **Arm-and-trigger** mode: arm window `1h..=30d` (default `7d`), pinned to
//!   an exact file SHA-256; fires on target re-run for `active_duration_secs`
//!   (default `1h`).
//! - **Delayed start** window: `1h..=24h` (default `24h`) with `StartNow`
//!   countdown; unused approved grants transition to `ExpiredUnused`.
//! - Proactive admin-issued grants, `bulk_grant` (multi-matcher replacement
//!   for non-compliant device-wide elevation maintenance windows), and
//!   approval-free self-elevation with mandatory reason logged for review.
//! - Immediate revocation of all non-terminal grants when a device enters
//!   `High` risk.
//! - Policy-signing Ed25519 signatures over canonical grant payloads so grants
//!   cannot be forged or tampered with in the agent cache.

#![forbid(unsafe_code)]

use std::fmt;

use palisade_proto::approvals::elevation_cr_crypto::ed25519_generate_pkcs8;
use palisade_proto::pki::{
    Domain, KeyPurpose, Kid, PublicKey, SignatureAlgorithm, Signer as _, SoftwareSigner,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Default tenant maximum grant duration: 30 days.
pub const DEFAULT_MAX_GRANT_DURATION_SECS: u64 = 30 * 86_400;
/// Hard ceiling for any grant duration: 12 months (360 days).
pub const ABSOLUTE_MAX_GRANT_DURATION_SECS: u64 = 12 * 30 * 86_400;
/// Minimum arm-and-trigger arm window: 1 hour.
pub const MIN_ARM_WINDOW_SECS: u64 = 3_600;
/// Maximum arm-and-trigger arm window: 30 days.
pub const MAX_ARM_WINDOW_SECS: u64 = 30 * 86_400;
/// Default arm-and-trigger arm window: 7 days.
pub const DEFAULT_ARM_WINDOW_SECS: u64 = 7 * 86_400;
/// Default active duration once an armed grant fires: 1 hour.
pub const DEFAULT_ARM_ACTIVE_DURATION_SECS: u64 = 3_600;
/// Minimum delayed-start window: 1 hour.
pub const MIN_DELAYED_START_WINDOW_SECS: u64 = 3_600;
/// Maximum delayed-start window: 24 hours.
pub const MAX_DELAYED_START_WINDOW_SECS: u64 = 24 * 3_600;
/// Default delayed-start window: 24 hours.
pub const DEFAULT_DELAYED_START_WINDOW_SECS: u64 = 24 * 3_600;
/// Default launch window for `Once` grants: 1 hour.
pub const DEFAULT_ONCE_LAUNCH_WINDOW_SECS: u64 = 3_600;
/// Default T-5 min and T-1 min expiry warning thresholds.
pub const DEFAULT_EXPIRY_WARNINGS_SECS: &[u64] = &[300, 60];
/// Maximum length of user justification or approver notes.
pub const MAX_TEXT_LEN: usize = 1024;
/// Maximum number of matchers inside a single `bulk_grant`.
pub const MAX_BULK_MATCHERS: usize = 64;

/// Lifecycle status of a per-process JIT elevation grant.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum GrantStatus {
    /// Awaiting administrator decision.
    Pending,
    /// Approved and waiting inside a delayed-start window for `StartNow`.
    Approved,
    /// Armed for arm-and-trigger; activates when the pinned target launches.
    Armed,
    /// Currently active within its launch window.
    Active,
    /// Launch window elapsed after at least one use (or non-delayed active expiry).
    Expired,
    /// Approved or armed window elapsed without ever being started/launched.
    ExpiredUnused,
    /// Explicitly revoked by an administrator or device-risk escalation.
    Revoked,
    /// All permitted uses (e.g., `Once`) have been consumed.
    Consumed,
    /// Request rejected by an administrator.
    Rejected,
}

impl GrantStatus {
    /// Whether this status is terminal and admits no further transitions.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Expired | Self::ExpiredUnused | Self::Revoked | Self::Consumed | Self::Rejected
        )
    }

    /// Whether a transition from `self` to `next` is permitted by the JIT
    /// grant state machine.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (
                Self::Pending,
                Self::Approved | Self::Armed | Self::Active | Self::Rejected | Self::Revoked
            ) | (
                Self::Approved,
                Self::Armed | Self::Active | Self::ExpiredUnused | Self::Revoked
            ) | (
                Self::Armed,
                Self::Active | Self::ExpiredUnused | Self::Revoked
            ) | (Self::Active, Self::Expired | Self::Consumed | Self::Revoked)
        )
    }
}

/// Device scope of a per-process JIT elevation grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GrantScopeDevice {
    /// Scoped to a single enrolled device ID.
    Device {
        /// Enrolled device identifier.
        device_id: String,
    },
    /// Scoped to a computer group.
    DeviceGroup {
        /// Computer group identifier.
        group_id: String,
    },
    /// Scoped to the entire tenant.
    Tenant,
}

impl GrantScopeDevice {
    /// Validates that required identifiers are non-empty.
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::InvalidField`] if an identifier is blank.
    pub fn validate(&self) -> Result<(), GrantError> {
        match self {
            Self::Device { device_id } if device_id.trim().is_empty() => Err(
                GrantError::InvalidField("scope_device.device_id cannot be empty".to_owned()),
            ),
            Self::DeviceGroup { group_id } if group_id.trim().is_empty() => Err(
                GrantError::InvalidField("scope_device.group_id cannot be empty".to_owned()),
            ),
            _ => Ok(()),
        }
    }

    /// Returns the specific device ID when scoped to a single device.
    #[must_use]
    pub fn device_id(&self) -> Option<&str> {
        match self {
            Self::Device { device_id } => Some(device_id.as_str()),
            Self::DeviceGroup { .. } | Self::Tenant => None,
        }
    }
}

/// Target matcher for a per-process elevation grant.
///
/// Path-only targets are explicitly prohibited by issue #158 and rejected by
/// [`GrantTarget::validate_and_normalize`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GrantTarget {
    /// Exact SHA-256 content hash matcher.
    Hash {
        /// 64-character hexadecimal SHA-256 digest.
        sha256: String,
        /// Optional human-readable file name (never used for matching).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        file_name: Option<String>,
    },
    /// Publisher + product (+ optional version bounds) matcher.
    PublisherProduct {
        /// Code-signing publisher subject.
        publisher: String,
        /// Signed product name.
        product: String,
        /// Optional minimum version bound.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_version: Option<String>,
        /// Optional maximum version bound.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_version: Option<String>,
    },
    /// Curated catalogue administrative task matcher.
    CatalogueAdminTask {
        /// Catalogue task identifier.
        task_id: String,
        /// Optional pinned SHA-256 for stricter matching.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha256: Option<String>,
    },
    /// Compliant replacement for a device-wide "everything runs as admin"
    /// maintenance window: a bounded set of concrete matchers logged as a
    /// normal grant (#158).
    Bulk {
        /// Concrete target matchers (no path-only or nested bulk entries).
        matchers: Vec<GrantTarget>,
    },
    /// Path-only matcher — accepted in input deserialisation only so the API
    /// returns a structured `path_only_target_disallowed` error (#158).
    PathOnly {
        /// Rejected path string.
        path: String,
    },
}

/// Validates a 64-character hex SHA-256 string and returns its lowercase form.
///
/// # Errors
///
/// Returns [`GrantError::InvalidField`] if the digest is not 64 hex chars.
pub fn normalize_sha256(raw: &str) -> Result<String, GrantError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(GrantError::InvalidField(
            "sha256 must be a 64-character hexadecimal digest".to_owned(),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

impl GrantTarget {
    /// Validates and normalizes the target matcher.
    ///
    /// # Errors
    ///
    /// Rejects [`GrantTarget::PathOnly`] with
    /// [`GrantError::PathOnlyTargetDisallowed`], and rejects malformed hashes,
    /// empty publisher/product fields, or empty/nested bulk matchers.
    pub fn validate_and_normalize(&mut self) -> Result<(), GrantError> {
        match self {
            Self::PathOnly { .. } => Err(GrantError::PathOnlyTargetDisallowed),
            Self::Hash { sha256, .. } => {
                *sha256 = normalize_sha256(sha256)?;
                Ok(())
            }
            Self::PublisherProduct {
                publisher, product, ..
            } => {
                if publisher.trim().is_empty() || product.trim().is_empty() {
                    return Err(GrantError::InvalidField(
                        "publisher and product must be non-empty".to_owned(),
                    ));
                }
                *publisher = publisher.trim().to_owned();
                *product = product.trim().to_owned();
                Ok(())
            }
            Self::CatalogueAdminTask { task_id, sha256 } => {
                if task_id.trim().is_empty() {
                    return Err(GrantError::InvalidField(
                        "catalogue admin task_id must be non-empty".to_owned(),
                    ));
                }
                *task_id = task_id.trim().to_owned();
                if let Some(digest) = sha256.as_mut() {
                    *digest = normalize_sha256(digest)?;
                }
                Ok(())
            }
            Self::Bulk { matchers } => {
                if matchers.is_empty() || matchers.len() > MAX_BULK_MATCHERS {
                    return Err(GrantError::InvalidField(format!(
                        "bulk_grant must contain 1..={MAX_BULK_MATCHERS} matchers"
                    )));
                }
                for m in matchers.iter_mut() {
                    if matches!(m, Self::Bulk { .. }) {
                        return Err(GrantError::InvalidField(
                            "nested bulk_grant matchers are not permitted".to_owned(),
                        ));
                    }
                    m.validate_and_normalize()?;
                }
                Ok(())
            }
        }
    }

    /// Returns the pinned SHA-256 digest when this target pins a single hash.
    #[must_use]
    pub fn pinned_sha256(&self) -> Option<&str> {
        match self {
            Self::Hash { sha256, .. } => Some(sha256.as_str()),
            Self::CatalogueAdminTask { sha256, .. } => sha256.as_deref(),
            Self::PublisherProduct { .. } | Self::Bulk { .. } | Self::PathOnly { .. } => None,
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
}

/// Token privilege profile granted to the elevated process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TokenProfile {
    /// Default least-privilege elevated token (removes dangerous privileges).
    #[default]
    ReducedAdmin,
    /// Full local administrator token (never auto-approved).
    FullAdmin,
}

/// Child-process elevation inheritance policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChildProcessPolicy {
    /// Re-evaluate every child process against policy (default, safest).
    #[default]
    Reevaluate,
    /// Child processes inherit the elevated token.
    Inherit,
    /// Explicitly drop elevation on child processes.
    DenyElevated,
}

/// Use count policy for a grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GrantUses {
    /// Single-use grant: consumed after the first elevated launch.
    Once,
    /// Unlimited launches within the launch window.
    Unlimited,
    /// Bounded number of launches within the launch window.
    Limited {
        /// Maximum number of launches (`>= 1`).
        max_uses: u32,
    },
}

/// Duration choice for a JIT elevation grant (#158).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "unit", content = "value", rename_all = "snake_case")]
pub enum GrantDuration {
    /// Single-use grant with default 1h launch window.
    Once,
    /// Minute preset (`15`, `30`, `60`, or custom `1..=60`).
    Minutes(u16),
    /// Hour duration (`1..=24`).
    Hours(u16),
    /// Day duration (`1..=30`).
    Days(u16),
    /// Month duration (`1..=12`, 30 days per month).
    Months(u8),
    /// Custom duration in seconds, subject to tenant cap.
    CustomSecs(u64),
}

impl GrantDuration {
    /// Converts the choice into seconds and validates it against `max_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::DurationOutOfRange`] when out of bounds or
    /// exceeding the tenant's `max_grant_duration_secs`.
    pub fn resolve_secs(self, max_secs: u64) -> Result<u64, GrantError> {
        let secs = match self {
            Self::Once => DEFAULT_ONCE_LAUNCH_WINDOW_SECS,
            Self::Minutes(m) if (1..=60).contains(&m) => u64::from(m) * 60,
            Self::Hours(h) if (1..=24).contains(&h) => u64::from(h) * 3_600,
            Self::Days(d) if (1..=30).contains(&d) => u64::from(d) * 86_400,
            Self::Months(mo) if (1..=12).contains(&mo) => u64::from(mo) * 30 * 86_400,
            Self::CustomSecs(s) if (60..=ABSOLUTE_MAX_GRANT_DURATION_SECS).contains(&s) => s,
            _ => {
                return Err(GrantError::DurationOutOfRange(
                    "duration outside supported preset ranges (Once, 1-60m, 1-24h, 1-30d, 1-12mo)"
                        .to_owned(),
                ));
            }
        };
        let cap = max_secs.min(ABSOLUTE_MAX_GRANT_DURATION_SECS);
        if secs > cap {
            return Err(GrantError::DurationOutOfRange(format!(
                "requested duration {secs}s exceeds tenant maximum {cap}s"
            )));
        }
        Ok(secs)
    }

    /// Default [`GrantUses`] implied by this duration choice.
    #[must_use]
    pub const fn implied_uses(self) -> GrantUses {
        match self {
            Self::Once => GrantUses::Once,
            _ => GrantUses::Unlimited,
        }
    }
}

/// Org-level selectable default elevation duration presets (#158).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DefaultElevationDuration {
    /// 1 hour.
    Hours1,
    /// 2 hours.
    Hours2,
    /// 6 hours.
    Hours6,
    /// 12 hours.
    Hours12,
    /// 24 hours.
    Hours24,
    /// No default (approver must choose explicitly).
    None,
}

impl DefaultElevationDuration {
    /// Duration in seconds, or `None` if no default is set.
    #[must_use]
    pub const fn as_secs(self) -> Option<u64> {
        match self {
            Self::Hours1 => Some(3_600),
            Self::Hours2 => Some(2 * 3_600),
            Self::Hours6 => Some(6 * 3_600),
            Self::Hours12 => Some(12 * 3_600),
            Self::Hours24 => Some(24 * 3_600),
            Self::None => None,
        }
    }
}

/// Provenance of a JIT elevation grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GrantSource {
    /// Created via user request + administrator approval workflow.
    Approval,
    /// Issued proactively by an administrator without a prior request.
    AdminProactive,
    /// Self-service elevation rule with user reason logged for review.
    SelfServiceRule,
    /// Automatically approved by threshold auto-approval policy.
    AutoApproval,
    /// Derived from an offline challenge/response flow.
    ChallengeResponse,
    /// Issued as a time-boxed multi-matcher `bulk_grant`.
    BulkGrant,
}

/// Endpoint risk classification used for auto-approval guardrails and
/// immediate revocation (#157, #158).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DeviceRiskLevel {
    /// Normal device posture.
    #[default]
    Low,
    /// Elevated risk requiring review.
    Medium,
    /// High risk: blocks auto-approval and triggers immediate grant revocation.
    High,
}

/// Arm-and-trigger configuration for a grant (#158).
///
/// The grant remains in [`GrantStatus::Armed`] until the user re-runs the
/// hash-pinned target within `[armed_at, arm_expires_at]`. When it fires,
/// the grant transitions to [`GrantStatus::Active`] for `active_duration_secs`
/// (default 1 hour).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ArmConfig {
    /// Arm window in seconds (`1h..=30d`, default `7d`).
    pub arm_window_secs: u64,
    /// Active elevation window once triggered (default `1h`).
    pub active_duration_secs: u64,
    /// Exact lowercase SHA-256 hash pinned to this armed grant.
    pub pinned_sha256: String,
    /// Unix timestamp (seconds UTC) when armed.
    pub armed_at: i64,
    /// Unix timestamp (seconds UTC) when the arm window expires.
    pub arm_expires_at: i64,
    /// Unix timestamp (seconds UTC) when triggered by target launch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triggered_at: Option<i64>,
}

impl ArmConfig {
    /// Creates and validates an [`ArmConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`GrantError`] if `arm_window_secs` is outside `1h..=30d`,
    /// `active_duration_secs` is zero or exceeds `max_duration_secs`, or
    /// `pinned_sha256` is not a valid 64-character hex digest.
    pub fn new(
        arm_window_secs: u64,
        active_duration_secs: u64,
        max_duration_secs: u64,
        pinned_sha256: &str,
        now_secs: i64,
    ) -> Result<Self, GrantError> {
        if !(MIN_ARM_WINDOW_SECS..=MAX_ARM_WINDOW_SECS).contains(&arm_window_secs) {
            return Err(GrantError::DurationOutOfRange(format!(
                "arm_window_secs must be between {MIN_ARM_WINDOW_SECS}s (1h) and {MAX_ARM_WINDOW_SECS}s (30d)"
            )));
        }
        if active_duration_secs < 60 || active_duration_secs > max_duration_secs {
            return Err(GrantError::DurationOutOfRange(format!(
                "arm active_duration_secs must be between 60s and {max_duration_secs}s"
            )));
        }
        let hash = normalize_sha256(pinned_sha256)?;
        let window_i64 = i64::try_from(arm_window_secs)
            .map_err(|_| GrantError::DurationOutOfRange("arm_window_secs overflow".to_owned()))?;
        Ok(Self {
            arm_window_secs,
            active_duration_secs,
            pinned_sha256: hash,
            armed_at: now_secs,
            arm_expires_at: now_secs.saturating_add(window_i64),
            triggered_at: None,
        })
    }
}

/// Delayed-start configuration for an approved grant (#158).
///
/// The approved grant sits in [`GrantStatus::Approved`] with a countdown until
/// the user clicks `StartNow` (or the start window expires into
/// [`GrantStatus::ExpiredUnused`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DelayedStartConfig {
    /// Start window in seconds (`1h..=24h`, default `24h`).
    pub start_window_secs: u64,
    /// Active launch-window duration once `StartNow` is clicked.
    pub active_duration_secs: u64,
    /// Unix timestamp (seconds UTC) when approved.
    pub approved_at: i64,
    /// Unix timestamp (seconds UTC) by which `StartNow` must be triggered.
    pub start_deadline: i64,
    /// Unix timestamp (seconds UTC) when `StartNow` was triggered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<i64>,
}

impl DelayedStartConfig {
    /// Creates and validates a [`DelayedStartConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::DurationOutOfRange`] if `start_window_secs` is
    /// outside `1h..=24h`.
    pub fn new(
        start_window_secs: u64,
        active_duration_secs: u64,
        now_secs: i64,
    ) -> Result<Self, GrantError> {
        if !(MIN_DELAYED_START_WINDOW_SECS..=MAX_DELAYED_START_WINDOW_SECS)
            .contains(&start_window_secs)
        {
            return Err(GrantError::DurationOutOfRange(format!(
                "delayed start_window_secs must be between {MIN_DELAYED_START_WINDOW_SECS}s (1h) and {MAX_DELAYED_START_WINDOW_SECS}s (24h)"
            )));
        }
        let window_i64 = i64::try_from(start_window_secs)
            .map_err(|_| GrantError::DurationOutOfRange("start_window_secs overflow".to_owned()))?;
        Ok(Self {
            start_window_secs,
            active_duration_secs,
            approved_at: now_secs,
            start_deadline: now_secs.saturating_add(window_i64),
            started_at: None,
        })
    }

    /// Remaining seconds until the delayed-start window expires, or `0` if
    /// already started or past deadline.
    #[must_use]
    pub fn countdown_secs(&self, now_secs: i64) -> u64 {
        if self.started_at.is_some() || now_secs >= self.start_deadline {
            return 0;
        }
        u64::try_from(self.start_deadline - now_secs).unwrap_or(0)
    }
}

/// Expiry parameters separating launch window, process lifetime, and
/// execution permit expiry (#158).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExpiryModel {
    /// Launch window start (UTC seconds).
    pub launch_window_not_before: i64,
    /// Launch window end (UTC seconds). Governs new launches, not running
    /// process lifetime.
    pub launch_window_not_after: i64,
    /// Separate execution permit expiry (UTC seconds), when elevation expires
    /// independently from the underlying execution allow permit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_not_after: Option<i64>,
    /// Optional hard limit on running process tree lifetime in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_duration_limit_secs: Option<u64>,
    /// Warning lead times before expiry in seconds (default `[300, 60]`).
    pub warn_before_expiry_secs: Vec<u64>,
}

/// Server policy-signing Ed25519 signature over canonical grant fields (#158).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GrantSignature {
    /// Policy-signing key ID (hex).
    pub kid: String,
    /// Signature algorithm label (`"ed25519"`).
    pub algorithm: String,
    /// Lowercase hex-encoded signature bytes (128 hex chars for Ed25519).
    pub signature_hex: String,
}

/// Server-authoritative JIT per-process elevation grant (#158).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ElevationGrant {
    /// Unique grant identifier (UUIDv7).
    pub id: String,
    /// Owning tenant identifier.
    pub tenant_id: String,
    /// Current lifecycle state.
    pub status: GrantStatus,
    /// Target user SID.
    pub scope_user: String,
    /// Device, group, or tenant scope.
    pub scope_device: GrantScopeDevice,
    /// Concrete executable matcher (never path-only).
    pub target: GrantTarget,
    /// Granted token profile (default `ReducedAdmin`).
    pub token_profile: TokenProfile,
    /// Child-process policy (default `Reevaluate`).
    pub children: ChildProcessPolicy,
    /// Permitted use count policy.
    pub uses: GrantUses,
    /// Recorded launch count reconciled from the agent.
    pub use_count: u32,
    /// Separated launch, execution, and process-lifetime expiry bounds.
    pub expiry: ExpiryModel,
    /// Optional arm-and-trigger state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arm: Option<ArmConfig>,
    /// Optional delayed-start window state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delayed_start: Option<DelayedStartConfig>,
    /// How the grant originated.
    pub source: GrantSource,
    /// Originating approval request ID, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Requesting principal ID.
    pub requester_id: String,
    /// Approving administrator ID (or `None` while pending / self-elevated).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_id: Option<String>,
    /// User-supplied justification.
    pub justification: String,
    /// Optional ITSM/helpdesk ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// Optional administrator note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_note: Option<String>,
    /// Whether `approver_note` is shown to the end user.
    pub approver_note_visible_to_user: bool,
    /// Whether revoking the grant terminates running elevated process trees.
    pub kill_on_revoke: bool,
    /// Set for approval-free self-elevation so it appears for retrospective
    /// review in the admin queue.
    pub self_approved_review_pending: bool,
    /// Essential Eight Restrict Administrative Privileges compliance flag.
    /// `true` for per-process JIT grants; compatibility modes are `false`.
    pub e8_compliant: bool,
    /// Creation timestamp (UTC seconds).
    pub created_at: i64,
    /// Last modification timestamp (UTC seconds).
    pub updated_at: i64,
    /// Revocation timestamp (UTC seconds), if revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<i64>,
    /// Revoking principal or system trigger (`device_risk:high`), if revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_by: Option<String>,
    /// Revocation reason, if revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_reason: Option<String>,
    /// Server policy-signing signature covering the grant's authoritative
    /// parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<GrantSignature>,
}

/// Per-tenant configuration for per-process JIT elevation grants (#158).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TenantElevationSettings {
    /// Maximum grant duration allowed by tenant lint policy (default 30 days).
    pub max_grant_duration_secs: u64,
    /// Selectable organisation default elevation duration (default 1 hour).
    pub default_elevation_duration: DefaultElevationDuration,
    /// Default arm-and-trigger arm window (default 7 days).
    pub default_arm_window_secs: u64,
    /// Default active duration once armed grant triggers (default 1 hour).
    pub default_arm_active_duration_secs: u64,
    /// Default delayed-start window (default 24 hours).
    pub default_delayed_start_window_secs: u64,
    /// Whether approvers must supply a note on approval.
    pub require_approver_note: bool,
    /// Whether approval-free self-elevation with reason is enabled.
    pub allow_self_elevation: bool,
    /// Maximum duration for self-elevation grants (default 1 hour).
    pub self_elevation_max_duration_secs: u64,
    /// Maximum uses for self-elevation grants (default 1).
    pub self_elevation_max_uses: u32,
    /// Immediately revoke active/armed grants when a device enters `High` risk.
    pub auto_revoke_on_high_risk: bool,
    /// Default warning lead times before expiry (`[300, 60]`).
    pub warn_before_expiry_secs: Vec<u64>,
}

impl Default for TenantElevationSettings {
    fn default() -> Self {
        Self {
            max_grant_duration_secs: DEFAULT_MAX_GRANT_DURATION_SECS,
            default_elevation_duration: DefaultElevationDuration::Hours1,
            default_arm_window_secs: DEFAULT_ARM_WINDOW_SECS,
            default_arm_active_duration_secs: DEFAULT_ARM_ACTIVE_DURATION_SECS,
            default_delayed_start_window_secs: DEFAULT_DELAYED_START_WINDOW_SECS,
            require_approver_note: false,
            allow_self_elevation: true,
            self_elevation_max_duration_secs: 3_600,
            self_elevation_max_uses: 1,
            auto_revoke_on_high_risk: true,
            warn_before_expiry_secs: DEFAULT_EXPIRY_WARNINGS_SECS.to_vec(),
        }
    }
}

/// Errors produced by JIT elevation grant operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrantError {
    /// Grant not found in the tenant.
    NotFound,
    /// Path-only targets are explicitly prohibited (#158).
    PathOnlyTargetDisallowed,
    /// Request field failed validation.
    InvalidField(String),
    /// Requested duration outside permitted bounds or tenant maximum.
    DurationOutOfRange(String),
    /// Lifecycle transition is not allowed from the current status.
    InvalidTransition {
        /// Current grant status.
        from: GrantStatus,
        /// Attempted target status.
        to: GrantStatus,
    },
    /// Arm-and-trigger requires a hash-pinned target or explicit SHA-256.
    ArmRequiresPinnedHash,
    /// Target SHA-256 did not match the armed grant's pinned hash.
    ArmedHashMismatch,
    /// Window (arm, delayed-start, or launch) has already expired.
    WindowExpired,
    /// Self-elevation is disabled or request exceeds self-elevation limits.
    SelfElevationDenied(String),
    /// Requester attempted to approve their own pending elevation grant.
    SelfApprovalNotAllowed,
    /// Internal cryptographic signing error.
    SigningFailed(String),
}

impl fmt::Display for GrantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => write!(f, "elevation grant not found"),
            Self::PathOnlyTargetDisallowed => {
                write!(f, "path-only elevation grant targets are not allowed")
            }
            Self::InvalidField(m) => write!(f, "invalid grant field: {m}"),
            Self::DurationOutOfRange(m) => write!(f, "duration out of range: {m}"),
            Self::InvalidTransition { from, to } => {
                write!(f, "invalid grant transition from {from:?} to {to:?}")
            }
            Self::ArmRequiresPinnedHash => {
                write!(f, "arm-and-trigger mode requires a hash-pinned target")
            }
            Self::ArmedHashMismatch => {
                write!(f, "launched file SHA-256 does not match armed grant hash")
            }
            Self::WindowExpired => write!(f, "grant window has expired"),
            Self::SelfElevationDenied(m) => write!(f, "self-elevation denied: {m}"),
            Self::SelfApprovalNotAllowed => {
                write!(f, "requesters cannot approve their own elevation grant")
            }
            Self::SigningFailed(m) => write!(f, "grant signing failed: {m}"),
        }
    }
}

impl std::error::Error for GrantError {}

/// Canonical signing payload for an [`ElevationGrant`].
///
/// Covers all security-relevant fields so modifying scope, target, token
/// profile, expiry, or uses invalidates the Ed25519 signature.
#[must_use]
pub fn canonical_grant_payload(grant: &ElevationGrant) -> Vec<u8> {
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

/// Policy-signing key holder for signing and verifying elevation grants.
pub struct GrantSigner {
    signer: SoftwareSigner,
    kid: Kid,
    public_key: PublicKey,
}

impl fmt::Debug for GrantSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrantSigner")
            .field("kid", &self.kid)
            .finish()
    }
}

impl GrantSigner {
    /// Generates a fresh Ed25519 `PolicySigning` keypair in unencrypted PKCS#8
    /// DER format suitable for encrypted persistence.
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::SigningFailed`] if CSPRNG key generation fails.
    pub fn generate_pkcs8() -> Result<Zeroizing<Vec<u8>>, GrantError> {
        ed25519_generate_pkcs8().map_err(|e| GrantError::SigningFailed(e.to_string()))
    }

    /// Imports an Ed25519 `PolicySigning` keypair from unencrypted PKCS#8 DER.
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::SigningFailed`] if `pkcs8_der` is malformed.
    pub fn from_pkcs8(pkcs8_der: &[u8]) -> Result<Self, GrantError> {
        let mut signer = SoftwareSigner::new();
        let kid = signer
            .import_pkcs8(
                KeyPurpose::PolicySigning,
                SignatureAlgorithm::Ed25519,
                pkcs8_der,
            )
            .map_err(|e| GrantError::SigningFailed(e.to_string()))?;
        let public_key = signer
            .public_key(&kid)
            .ok_or_else(|| GrantError::SigningFailed("missing imported public key".to_owned()))?;
        Ok(Self {
            signer,
            kid,
            public_key,
        })
    }

    /// Generates a fresh Ed25519 `PolicySigning` keypair.
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::SigningFailed`] if key generation fails.
    pub fn generate() -> Result<Self, GrantError> {
        let pkcs8 = Self::generate_pkcs8()?;
        Self::from_pkcs8(&pkcs8)
    }

    /// Public verification key for agent caches.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Signs `grant` with `Domain::Policy` and Ed25519.
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::SigningFailed`] if the signer fails.
    pub fn sign_grant(&self, grant: &ElevationGrant) -> Result<GrantSignature, GrantError> {
        let payload = canonical_grant_payload(grant);
        let sig = self
            .signer
            .sign(&self.kid, Domain::Policy, &payload)
            .map_err(|e| GrantError::SigningFailed(e.to_string()))?;
        Ok(GrantSignature {
            kid: self.kid.to_string(),
            algorithm: "ed25519".to_owned(),
            signature_hex: encode_hex(sig.bytes()),
        })
    }

    /// Verifies `grant.signature` against `self.public_key`.
    #[must_use]
    pub fn verify_grant(&self, grant: &ElevationGrant) -> bool {
        verify_grant_with_key(grant, &self.public_key)
    }
}

/// Verifies `grant.signature` using an explicit [`PublicKey`].
#[must_use]
pub fn verify_grant_with_key(grant: &ElevationGrant, public_key: &PublicKey) -> bool {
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

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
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

/// Validates a non-empty bounded text field (e.g., justification or reason).
///
/// # Errors
///
/// Returns [`GrantError::InvalidField`] if empty or longer than [`MAX_TEXT_LEN`].
pub fn validate_required_text(field: &str, value: &str) -> Result<String, GrantError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(GrantError::InvalidField(format!("{field} is required")));
    }
    if trimmed.len() > MAX_TEXT_LEN {
        return Err(GrantError::InvalidField(format!(
            "{field} exceeds maximum length of {MAX_TEXT_LEN} bytes"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Validates an optional bounded text field.
///
/// # Errors
///
/// Returns [`GrantError::InvalidField`] if longer than [`MAX_TEXT_LEN`].
pub fn validate_optional_text(
    field: &str,
    value: Option<String>,
) -> Result<Option<String>, GrantError> {
    let Some(v) = value else {
        return Ok(None);
    };
    let trimmed = v.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_TEXT_LEN {
        return Err(GrantError::InvalidField(format!(
            "{field} exceeds maximum length of {MAX_TEXT_LEN} bytes"
        )));
    }
    Ok(Some(trimmed.to_owned()))
}
