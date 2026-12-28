//! Verifying and redeeming break-glass credentials (#222 mechanisms A, B, C, D,
//! and signed device release commands, ADR 0018 rule 3) as pure functions of
//! the credential, device trust/secrets, active policy, clock, and protected
//! [`State`].
//!
//! # Mechanism A — server-signed unlock token
//!
//! A token is accepted only if all of these hold:
//!
//! 1. It decodes, and [`UnlockToken::verify`] accepts it for this device
//!    and tenant against the device's trust set at `now`.
//! 2. Its end is after the stored floor, so setting the clock back cannot
//!    revive an expired token.
//! 3. Its nonce is not in the server-revoked list (applies to both single-use
//!    and reusable diagnostics tokens).
//! 4. Its nonce is not in the redeemed list (single use).
//! 5. It allows the operation asked for.
//!
//! # Mechanism B — per-group stop/uninstall code
//!
//! Allowed only when `break_glass.stopcode_enabled` is `true` and a valid
//! Argon2id (or legacy PBKDF2) `stopcode_hash` is present in policy, scoped to
//! [`Operation::Stop`] and [`Operation::Uninstall`], and protected by
//! persistent progressive lockout.
//!
//! # Mechanism C — offline rotating daily code
//!
//! Allowed when `break_glass.daily_code_enabled` is `true` and the device holds
//! its sealed 256-bit [`DeviceSecret`]. Derives the UTC calendar day from
//! `max(now, state.floor)` (so wall-clock rollback cannot revive expired codes),
//! checks `±daily_code_tolerance_days` (`0..=1`) in constant time, enforces
//! once-per-day-per-operation single use durably in [`State`], and integrates
//! with progressive lockout.
//!
//! # Mechanism D — local CLI password
//!
//! Verifies against the policy-delivered Argon2id `cli_password_hash` in
//! constant time under persistent progressive lockout (cleared on success or
//! remote administrator unlock on check-in).

use std::fmt;
use std::time::Duration;

use palisade_policy::model::PolicySettings;
use palisade_proto::{
    events::{HostId, TenantId, Timestamp},
    pki::{
        SkewTolerance, TrustSet,
        daily_code::{DailyCode, DailyCodeError, DeviceSecret, UtcDay},
        secret_code::SecretCodeHash,
        unlock::{
            DecodeError, Operation, Operations, Rejection, ReleaseClaims, ReleaseCommand,
            UnlockToken, random_nonce,
        },
    },
};

use super::lockout::LockoutPolicy;
use super::state::{DeviceRelease, Notice, NoticeKind, OpenSession, Redeemed, State, StateError};

/// Default duration of an unlock session opened by a local credential
/// (Mechanisms B, C, or D): 30 minutes.
pub const DEFAULT_LOCAL_SESSION_MICROS: i64 = 30 * 60 * 1_000_000;

/// What a signed token or release command is checked against.
#[derive(Debug, Clone)]
pub struct Device {
    /// This device.
    pub device: HostId,
    /// Its tenant.
    pub tenant: TenantId,
    /// Its current trust set.
    pub trust: TrustSet,
}

/// Break-glass credential presented for one of the four `#222` mechanisms.
#[derive(Clone, Copy)]
pub enum BreakGlassCredential<'a> {
    /// Mechanism A: server-signed Crockford-base32 unlock token.
    UnlockToken(&'a str),
    /// Mechanism B: per-group static stop/uninstall secret.
    GroupStopCode(&'a str),
    /// Mechanism C: 10-digit offline daily code.
    DailyCode(&'a str),
    /// Mechanism D: local CLI break-glass password.
    CliPassword(&'a str),
    /// Local IPC credential that may be a daily code, group stop code, or CLI
    /// password. Checks progressive lockout ONCE before running any Argon2id
    /// hash, and avoids verifying the same password hash twice.
    AutoLocal(&'a str),
}

impl fmt::Debug for BreakGlassCredential<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnlockToken(_) => f.write_str("BreakGlassCredential::UnlockToken([REDACTED])"),
            Self::GroupStopCode(_) => {
                f.write_str("BreakGlassCredential::GroupStopCode([REDACTED])")
            }
            Self::DailyCode(_) => f.write_str("BreakGlassCredential::DailyCode([REDACTED])"),
            Self::CliPassword(_) => f.write_str("BreakGlassCredential::CliPassword([REDACTED])"),
            Self::AutoLocal(_) => f.write_str("BreakGlassCredential::AutoLocal([REDACTED])"),
        }
    }
}

/// Active break-glass policy settings resolved from [`PolicySettings`].
#[derive(Clone, Debug)]
pub struct BreakGlassPolicy {
    /// Whether Mechanism B (per-group stop code) is enabled.
    pub stopcode_enabled: bool,
    /// Parsed Argon2id/PBKDF2 hash for Mechanism B, if configured.
    pub stopcode_hash: Option<SecretCodeHash>,
    /// Parsed Argon2id/PBKDF2 hash for Mechanism D, if configured.
    pub cli_password_hash: Option<SecretCodeHash>,
    /// Whether Mechanism C (offline daily code) is enabled.
    pub daily_code_enabled: bool,
    /// Calendar-day skew tolerance (`0..=1`) for Mechanism C.
    pub daily_code_tolerance_days: u8,
    /// Progressive brute-force lockout configuration for Mechanisms B/C/D.
    pub lockout: LockoutPolicy,
    /// Policy `ui.hide_uninstall` setting.
    pub hide_uninstall: bool,
    /// Policy `uninstall.allow_without_token_when_unmanaged` setting.
    pub allow_uninstall_when_unmanaged: bool,
    /// Session duration opened by local credentials (Mechanisms B/C/D).
    pub local_session_micros: i64,
}

impl Default for BreakGlassPolicy {
    fn default() -> Self {
        Self {
            stopcode_enabled: false,
            stopcode_hash: None,
            cli_password_hash: None,
            daily_code_enabled: false,
            daily_code_tolerance_days: 1,
            lockout: LockoutPolicy::default(),
            hide_uninstall: false,
            allow_uninstall_when_unmanaged: false,
            local_session_micros: DEFAULT_LOCAL_SESSION_MICROS,
        }
    }
}

impl BreakGlassPolicy {
    /// Extracts break-glass, UI, and uninstall policy settings from a validated
    /// [`PolicySettings`] document. Unparseable hashes fail closed (`None`).
    #[must_use]
    pub fn from_policy_settings(settings: &PolicySettings) -> Self {
        let mut out = Self {
            hide_uninstall: settings.ui.as_ref().is_some_and(|u| u.hide_uninstall),
            allow_uninstall_when_unmanaged: settings
                .uninstall
                .as_ref()
                .is_some_and(|u| u.allow_without_token_when_unmanaged),
            ..Self::default()
        };
        if let Some(bg) = &settings.break_glass {
            out.stopcode_enabled = bg.stopcode_enabled;
            out.stopcode_hash = bg
                .stopcode_hash
                .as_deref()
                .and_then(|s| SecretCodeHash::parse(s).ok());
            out.cli_password_hash = bg
                .cli_password_hash
                .as_deref()
                .and_then(|s| SecretCodeHash::parse(s).ok());
            out.daily_code_enabled = bg.daily_code_enabled;
            out.daily_code_tolerance_days = bg.daily_code_tolerance_days.min(1);
            out.lockout = LockoutPolicy {
                max_failures: bg.cli_lockout_threshold.max(1),
                window: Duration::from_secs(u64::from(bg.cli_lockout_window_secs)),
                lockout_duration: Duration::from_secs(u64::from(bg.cli_lockout_duration_secs)),
                progressive: bg.cli_lockout_progressive,
            };
        }
        out
    }
}

/// Verifies `text` (Mechanism A) for `device` at `now` and, if it allows `op`,
/// records it in `state` and returns the session it opens.
///
/// # Errors
///
/// The first [`RedeemError`] that applies; `state` is then unchanged.
pub fn redeem(
    state: &mut State,
    text: &str,
    device: &Device,
    now: Timestamp,
    op: Operation,
) -> Result<OpenSession, RedeemError> {
    let token = UnlockToken::from_text(text).map_err(RedeemError::Malformed)?;
    let claims = token
        .verify(
            &device.trust,
            device.device,
            device.tenant,
            now,
            SkewTolerance::DEFAULT,
        )
        .map_err(RedeemError::Rejected)?;
    let expires = claims.expires.unix_micros();
    if expires <= state.floor {
        return Err(RedeemError::Rejected(Rejection::Expired));
    }
    if state.was_revoked(&claims.nonce) {
        return Err(RedeemError::Revoked);
    }
    if state.was_redeemed(&claims.nonce) {
        return Err(RedeemError::Replay);
    }
    if !claims.ops.contains(op) {
        return Err(RedeemError::NotAllowed(op));
    }
    let lifetime = expires.saturating_sub(claims.not_before.unix_micros());
    let left = expires.saturating_sub(now.unix_micros());
    let session = OpenSession {
        token: Redeemed {
            nonce: claims.nonce,
            expires,
        },
        ops: claims.ops.bits(),
        max_micros: lifetime.min(left).max(0),
    };
    if claims.single_use {
        state.redeem(session).map_err(RedeemError::State)?;
    } else {
        state.session = Some(session);
    }
    Ok(session)
}

/// Verifies and redeems any of the four `#222` break-glass mechanisms
/// (`UnlockToken`, `GroupStopCode`, `DailyCode`, or `CliPassword`) for `op`,
/// updating `state` (sessions, single-use trackers, progressive lockout, and
/// audit notices) durably.
///
/// # Errors
///
/// [`RedeemError`] describing why verification failed. Note that for
/// Mechanisms B, C, and D a failed credential updates `state.lockout` and
/// queues audit notices so brute-force attempts persist across calls.
pub fn redeem_with_mechanism(
    state: &mut State,
    credential: BreakGlassCredential<'_>,
    device: &Device,
    daily_secret: Option<&DeviceSecret>,
    policy: &BreakGlassPolicy,
    now: Timestamp,
    op: Operation,
) -> Result<OpenSession, RedeemError> {
    let at = now.unix_micros();
    let effective_now = at.max(state.floor);
    match credential {
        BreakGlassCredential::UnlockToken(text) => redeem(state, text, device, now, op),
        BreakGlassCredential::GroupStopCode(candidate) => {
            if !policy.stopcode_enabled {
                return Err(RedeemError::MechanismDisabled);
            }
            let Some(expected) = &policy.stopcode_hash else {
                return Err(RedeemError::MechanismDisabled);
            };
            // Mechanism B is strictly a stop/uninstall secret (#222).
            if !matches!(op, Operation::Stop | Operation::Uninstall) {
                state.notice(Notice {
                    kind: NoticeKind::OperationDenied,
                    detail: op.index(),
                    at,
                });
                return Err(RedeemError::NotAllowed(op));
            }
            verify_local_secret(
                state,
                expected,
                candidate,
                op,
                NoticeKind::GroupStopCodeUsed,
                policy,
                effective_now,
                at,
            )
        }
        BreakGlassCredential::CliPassword(candidate) => {
            let Some(expected) = &policy.cli_password_hash else {
                return Err(RedeemError::MechanismDisabled);
            };
            verify_local_secret(
                state,
                expected,
                candidate,
                op,
                NoticeKind::CliPasswordUsed,
                policy,
                effective_now,
                at,
            )
        }
        BreakGlassCredential::DailyCode(candidate) => {
            if !policy.daily_code_enabled {
                return Err(RedeemError::MechanismDisabled);
            }
            let Some(secret) = daily_secret else {
                return Err(RedeemError::MechanismDisabled);
            };
            if let Err(remaining_secs) = state.lockout.check(effective_now, policy.lockout) {
                return Err(RedeemError::LockedOut { remaining_secs });
            }
            let effective_ts = Timestamp::from_unix_micros(effective_now).unwrap_or(now);
            let today = UtcDay::from_timestamp(effective_ts);
            state.prune_daily_days(today.to_unix_days());
            let Some(ops) = Operations::new(&[op]) else {
                return Err(RedeemError::NotAllowed(op));
            };
            match DailyCode::verify(
                secret,
                candidate,
                today,
                ops,
                policy.daily_code_tolerance_days,
            ) {
                Ok(matched_day) => {
                    if state.was_daily_used(matched_day, op) {
                        state.notice(Notice {
                            kind: NoticeKind::Replay,
                            detail: op.index(),
                            at,
                        });
                        return Err(RedeemError::Replay);
                    }
                    state
                        .record_daily_use(matched_day, op)
                        .map_err(RedeemError::State)?;
                    state.lockout.record_success();
                    let session = open_local_session(state, op, effective_now, policy)?;
                    state.notice(Notice {
                        kind: NoticeKind::DailyCodeUsed,
                        detail: op.index(),
                        at,
                    });
                    Ok(session)
                }
                Err(DailyCodeError::ToleranceTooLarge) => Err(RedeemError::MechanismDisabled),
                Err(_) => Err(record_local_failure(
                    state,
                    op,
                    policy.lockout,
                    effective_now,
                    at,
                )),
            }
        }
        BreakGlassCredential::AutoLocal(candidate) => {
            let stop_available = policy.stopcode_enabled
                && policy.stopcode_hash.is_some()
                && matches!(op, Operation::Stop | Operation::Uninstall);
            let cli_available = policy.cli_password_hash.is_some();
            let daily_available = policy.daily_code_enabled && daily_secret.is_some();
            if !stop_available && !cli_available && !daily_available {
                return Err(RedeemError::MechanismDisabled);
            }
            // Enforce progressive lockout BEFORE running any Argon2id verification.
            if let Err(remaining_secs) = state.lockout.check(effective_now, policy.lockout) {
                return Err(RedeemError::LockedOut { remaining_secs });
            }
            // Try fast HMAC daily code first (microseconds, no Argon2id).
            if daily_available
                && let Some(secret) = daily_secret
                && DailyCode::parse(candidate).is_ok()
                && let Some(ops) = Operations::new(&[op])
            {
                let effective_ts = Timestamp::from_unix_micros(effective_now).unwrap_or(now);
                let today = UtcDay::from_timestamp(effective_ts);
                state.prune_daily_days(today.to_unix_days());
                if let Ok(matched_day) = DailyCode::verify(
                    secret,
                    candidate,
                    today,
                    ops,
                    policy.daily_code_tolerance_days,
                ) {
                    if state.was_daily_used(matched_day, op) {
                        state.notice(Notice {
                            kind: NoticeKind::Replay,
                            detail: op.index(),
                            at,
                        });
                        return Err(RedeemError::Replay);
                    }
                    state
                        .record_daily_use(matched_day, op)
                        .map_err(RedeemError::State)?;
                    state.lockout.record_success();
                    let session = open_local_session(state, op, effective_now, policy)?;
                    state.notice(Notice {
                        kind: NoticeKind::DailyCodeUsed,
                        detail: op.index(),
                        at,
                    });
                    return Ok(session);
                }
            }
            if stop_available
                && let Some(expected) = &policy.stopcode_hash
                && expected.verify(candidate)
            {
                state.lockout.record_success();
                let session = open_local_session(state, op, effective_now, policy)?;
                state.notice(Notice {
                    kind: NoticeKind::GroupStopCodeUsed,
                    detail: op.index(),
                    at,
                });
                return Ok(session);
            }
            if let Some(expected) = &policy.cli_password_hash
                && expected.verify(candidate)
            {
                state.lockout.record_success();
                let session = open_local_session(state, op, effective_now, policy)?;
                state.notice(Notice {
                    kind: NoticeKind::CliPasswordUsed,
                    detail: op.index(),
                    at,
                });
                return Ok(session);
            }
            Err(record_local_failure(
                state,
                op,
                policy.lockout,
                effective_now,
                at,
            ))
        }
    }
}

/// Verifies a server-signed [`ReleaseCommand`] for `device` at `now` and
/// records it in `state.release` if valid (#222
/// `uninstall.allow_without_token_when_unmanaged`).
///
/// # Errors
///
/// [`RedeemError::Rejected`] if signature, device/tenant, or time checks fail.
pub fn apply_release(
    state: &mut State,
    cmd: &ReleaseCommand,
    device: &Device,
    allow_without_token: bool,
    now: Timestamp,
) -> Result<ReleaseClaims, RedeemError> {
    let claims = cmd
        .verify(
            &device.trust,
            device.device,
            device.tenant,
            now,
            SkewTolerance::DEFAULT,
        )
        .map_err(RedeemError::Rejected)?;
    let expires = claims.expires.unix_micros();
    if expires <= state.floor {
        return Err(RedeemError::Rejected(Rejection::Expired));
    }
    state.release = Some(DeviceRelease {
        nonce: claims.nonce,
        issued_at: claims.issued_at.unix_micros(),
        expires,
        allow_without_token,
    });
    state.notice(Notice {
        kind: NoticeKind::DeviceReleased,
        detail: 0,
        at: now.unix_micros(),
    });
    Ok(claims.clone())
}

#[allow(clippy::too_many_arguments)]
fn verify_local_secret(
    state: &mut State,
    expected: &SecretCodeHash,
    candidate: &str,
    op: Operation,
    success_notice: NoticeKind,
    policy: &BreakGlassPolicy,
    effective_now: i64,
    at: i64,
) -> Result<OpenSession, RedeemError> {
    if let Err(remaining_secs) = state.lockout.check(effective_now, policy.lockout) {
        return Err(RedeemError::LockedOut { remaining_secs });
    }
    if expected.verify(candidate) {
        state.lockout.record_success();
        let session = open_local_session(state, op, effective_now, policy)?;
        state.notice(Notice {
            kind: success_notice,
            detail: op.index(),
            at,
        });
        return Ok(session);
    }
    Err(record_local_failure(
        state,
        op,
        policy.lockout,
        effective_now,
        at,
    ))
}

fn record_local_failure(
    state: &mut State,
    op: Operation,
    lockout_policy: LockoutPolicy,
    effective_now: i64,
    at: i64,
) -> RedeemError {
    match state.lockout.record_failure(effective_now, lockout_policy) {
        Some((failures, duration_secs)) => {
            state.notice(Notice {
                kind: NoticeKind::CliLockedOut,
                detail: u8::try_from(failures).unwrap_or(u8::MAX),
                at,
            });
            RedeemError::LockedOut {
                remaining_secs: duration_secs,
            }
        }
        None => {
            state.notice(Notice {
                kind: NoticeKind::CliAuthFailed,
                detail: op.index(),
                at,
            });
            RedeemError::InvalidCredential
        }
    }
}

fn open_local_session(
    state: &mut State,
    op: Operation,
    effective_now: i64,
    policy: &BreakGlassPolicy,
) -> Result<OpenSession, RedeemError> {
    let nonce = random_nonce().map_err(|_| RedeemError::RandomFailed)?;
    let duration = policy.local_session_micros.max(1);
    let expires = effective_now.saturating_add(duration);
    let session = OpenSession {
        token: Redeemed { nonce, expires },
        ops: op.bit(),
        max_micros: duration,
    };
    state.session = Some(session);
    Ok(session)
}

/// Why a break-glass credential was not redeemed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedeemError {
    /// It is not a valid unlock token.
    Malformed(DecodeError),
    /// It failed cryptographic verification, or the floor shows it has expired.
    Rejected(Rejection),
    /// The unlock token was revoked by the server.
    Revoked,
    /// It was redeemed before (token nonce or daily-code `(day, op)` replay).
    Replay,
    /// It does not allow the requested operation.
    NotAllowed(Operation),
    /// The state has no room for it.
    State(StateError),
    /// The requested mechanism is disabled or not configured in policy/identity.
    MechanismDisabled,
    /// Local credential verification failed (wrong stop code, daily code, or
    /// CLI password).
    InvalidCredential,
    /// Local CLI verification is currently locked out due to repeated failures.
    LockedOut {
        /// Remaining lockout duration in seconds.
        remaining_secs: u64,
    },
    /// OS CSPRNG failed when generating a local session nonce.
    RandomFailed,
}

impl fmt::Display for RedeemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(e) => write!(f, "not an unlock token: {e}"),
            Self::Rejected(r) => write!(f, "the unlock token was refused: {r}"),
            Self::Revoked => f.write_str("the unlock token has been revoked"),
            Self::Replay => f.write_str("the unlock credential has already been used"),
            Self::NotAllowed(op) => write!(f, "the unlock credential does not allow {op}"),
            Self::State(e) => e.fmt(f),
            Self::MechanismDisabled => {
                f.write_str("this break-glass mechanism is not enabled by policy")
            }
            Self::InvalidCredential => f.write_str("invalid break-glass credential"),
            Self::LockedOut { remaining_secs } => {
                write!(
                    f,
                    "local CLI break-glass is locked out for {remaining_secs} seconds"
                )
            }
            Self::RandomFailed => f.write_str("secure random generation failed"),
        }
    }
}

impl std::error::Error for RedeemError {}
