//! The break-glass state kept in protected storage (ADR 0018's time rules,
//! #222's single-use, revocation, daily-code, lockout, and release rules):
//! the trusted-time floor, redeemed token nonces, server-revoked token nonces
//! and pending check-in confirmations, open unlock session, daily-code
//! redemptions, progressive CLI lockout state, and verified device release.
//!
//! It is one small file, sealed by a [`Protector`] (machine-scope DPAPI on
//! Windows) under its own purpose, in the agent's SYSTEM-only data folder.
//! A file that is present but does not unseal or decode is an error, never
//! a fresh start: a fresh start would forget which tokens were redeemed or
//! revoked.
//!
//! The encoding is fixed-layout and canonical. Version 1 files decode cleanly
//! with empty v2 sections; every save writes version 2:
//!
//! ```text
//! state    = version:u8 (1 | 2)
//!            floor:i64                         microseconds since the epoch
//!            n:u16 (0..=MAX_REDEEMED) entry * n
//!            session:u8 (0 | 1) [entry ops:u16 max_micros:i64]
//!            n_notices:u8 (0..=MAX_NOTICES) notice * n_notices
//!            [v2 only:
//!              n_revoked:u16 (0..=MAX_REDEEMED) entry * n_revoked
//!              n_pending_acks:u8 (0..=MAX_PENDING_ACKS) nonce:[u8;16] * n_pending_acks
//!              has_daily_hw:u8 (0 | 1) [daily_hw:i64]
//!              n_daily:u8 (0..=MAX_DAILY_USES) (unix_days:i64 op_bit:u16) * n_daily
//!              n_lock_fail:u8 (0..=MAX_LOCKOUT_FAILURES) i64 * n_lock_fail
//!              has_lock_until:u8 (0 | 1) [locked_until_floor:i64]
//!              consecutive_lockouts:u32
//!              has_reset_id:u8 (0 | 1) [reset_id:[u8;16]]
//!              has_release:u8 (0 | 1) [nonce:[u8;16] issued_at:i64 expires:i64 allow:u8]
//!            ]
//! entry    = nonce:[u8;16] expires:i64
//! notice   = kind:u8 detail:u8 at:i64
//! ```

use std::{
    fmt,
    fs::OpenOptions,
    io,
    path::{Path, PathBuf},
};

use palisade_proto::{
    comms::MAX_UNLOCK_REVOCATIONS,
    events::Uuid7,
    pki::{daily_code::UtcDay, unlock::Operation},
};

use crate::policy_cache::{Protector, RecordSlot};

use super::lockout::{LockoutPolicy, MAX_DAILY_USES};

mod recovery;
pub use recovery::{JournalRecovery, RecoveryRedemption};

/// The protection purpose of the state file.
pub const STATE_PURPOSE: &[u8] = b"palisade-tamper-state-v1";
/// The state file's name in the data folder.
pub const STATE_FILE: &str = "tamper.state";
/// The most redeemed (or revoked) nonces kept. A redemption that would need
/// more, with none old enough to prune, is refused (fail closed).
pub const MAX_REDEEMED: usize = 1024;
/// Maximum pending revocation acknowledgements queued for check-in confirmation.
pub const MAX_PENDING_ACKS: usize = MAX_UNLOCK_REVOCATIONS;
/// Maximum failed local CLI attempts retained in the sliding lockout window.
pub const MAX_LOCKOUT_FAILURES: usize = 64;
const VERSION_1: u8 = 1;
const VERSION: u8 = 2;

/// A redeemed or revoked token: its nonce, and when it expires / may be pruned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Redeemed {
    /// The token's nonce.
    pub nonce: [u8; 16],
    /// The token's `exp` (or revocation retention deadline), in microseconds
    /// since the epoch.
    pub expires: i64,
}

/// An unlock session that was opened and not yet recorded as ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenSession {
    /// The token (or synthetic local-session) identifier that opened it.
    pub token: Redeemed,
    /// The operations it allows (`palisade_proto::pki::unlock::Operations`
    /// bits).
    pub ops: u16,
    /// The longest the session may last, in microseconds of monotonic time
    /// from when the service takes it up: never more than the token's own
    /// duration, nor than what was left of it when it was redeemed.
    pub max_micros: i64,
}

/// One redeemed offline daily code (`(UtcDay, Operation)` pair, #222 C).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DailyUse {
    /// UTC calendar day as days since `1970-01-01`.
    pub unix_days: i64,
    /// Operation bit from `Operation::bit()`.
    pub op_bit: u16,
}

/// Persisted progressive CLI lockout state (#222 D), anchored to the monotonic
/// trusted-time floor so wall-clock rollback cannot bypass lockout across
/// restarts or CLI invocations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PersistedLockout {
    /// Failure timestamps (trusted-time micros) inside the sliding window.
    pub failures: Vec<i64>,
    /// Trusted-time micros timestamp until which CLI credentials are locked out.
    pub locked_until_floor: Option<i64>,
    /// Consecutive lockouts since the last successful auth or remote reset.
    pub consecutive_lockouts: u32,
    /// Last remote admin lockout reset command ID applied (idempotency guard).
    pub last_remote_reset_id: Option<Uuid7>,
}

impl PersistedLockout {
    /// Checks whether attempts are currently locked out at trusted time
    /// `now_floor`. Returns `Ok(())` if permitted, or `Err(remaining_secs)`.
    ///
    /// # Errors
    ///
    /// Remaining lockout duration in seconds (rounded up, at least 1) while
    /// locked out.
    pub fn check(&mut self, now_floor: i64, policy: LockoutPolicy) -> Result<(), u64> {
        if let Some(until) = self.locked_until_floor {
            if now_floor < until {
                let rem_us = u64::try_from(until.saturating_sub(now_floor)).unwrap_or(0);
                return Err(rem_us.div_ceil(1_000_000).max(1));
            }
            self.locked_until_floor = None;
        }
        self.prune_window(now_floor, policy);
        Ok(())
    }

    /// Records a failed verification at trusted time `now_floor`. Returns
    /// `Some((failures, duration_secs))` when this failure triggers a lockout,
    /// or `None` when still below threshold.
    pub fn record_failure(&mut self, now_floor: i64, policy: LockoutPolicy) -> Option<(u32, u64)> {
        self.prune_window(now_floor, policy);
        if self.failures.len() < MAX_LOCKOUT_FAILURES {
            self.failures.push(now_floor);
        }
        let max_failures = policy.max_failures.max(1);
        let attempts = u32::try_from(self.failures.len()).unwrap_or(u32::MAX);
        if attempts >= max_failures {
            self.consecutive_lockouts = self.consecutive_lockouts.saturating_add(1);
            let dur = policy.duration_for_strike(self.consecutive_lockouts);
            let dur_us = i64::try_from(dur.as_micros()).unwrap_or(i64::MAX);
            self.locked_until_floor = Some(now_floor.saturating_add(dur_us));
            self.failures.clear();
            Some((attempts, dur.as_secs()))
        } else {
            None
        }
    }

    /// Resets failures, active lockout, and progressive strike count on
    /// successful authentication.
    pub fn record_success(&mut self) {
        self.failures.clear();
        self.locked_until_floor = None;
        self.consecutive_lockouts = 0;
    }

    /// Applies an authenticated remote admin lockout reset (`reset_id`).
    /// Returns `true` if newly applied (idempotent for repeated `reset_id`).
    pub fn apply_remote_reset(&mut self, reset_id: Uuid7) -> bool {
        if self.last_remote_reset_id == Some(reset_id) {
            return false;
        }
        self.failures.clear();
        self.locked_until_floor = None;
        self.consecutive_lockouts = 0;
        self.last_remote_reset_id = Some(reset_id);
        true
    }

    fn prune_window(&mut self, now_floor: i64, policy: LockoutPolicy) {
        let win_us = i64::try_from(policy.window.as_micros()).unwrap_or(i64::MAX);
        self.failures
            .retain(|&ts| now_floor.saturating_sub(ts) < win_us);
    }
}

/// Verified server-signed device release command persisted for unmanaged
/// uninstall (#222 `uninstall.allow_without_token_when_unmanaged`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceRelease {
    /// Command's 128-bit nonce.
    pub nonce: [u8; 16],
    /// Command's `issued_at` timestamp (micros).
    pub issued_at: i64,
    /// Command's `expires` timestamp (micros).
    pub expires: i64,
    /// Whether policy permitted tokenless uninstall when released.
    pub allow_without_token: bool,
}

/// What the command-line unlock leaves for the service to report, since it
/// has no event pipeline of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Notice {
    /// What happened.
    pub kind: NoticeKind,
    /// The [`palisade_proto::pki::unlock::Rejection`] or operation index,
    /// by kind.
    pub detail: u8,
    /// The wall-clock time, microseconds since the epoch.
    pub at: i64,
}

/// The kinds of [`Notice`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoticeKind {
    /// An uninstall was attempted without a valid token.
    UninstallBlocked,
    /// A token was refused.
    Rejected,
    /// A token was presented again.
    Replay,
    /// A server-revoked unlock token was presented.
    Revoked,
    /// A protected operation was denied.
    OperationDenied,
    /// Local CLI lockout triggered.
    CliLockedOut,
    /// Local CLI password or credential failed verification.
    CliAuthFailed,
    /// A per-group stop code authorised an operation.
    GroupStopCodeUsed,
    /// An offline daily code authorised an operation.
    DailyCodeUsed,
    /// A local CLI password authorised an operation.
    CliPasswordUsed,
    /// A signed device-release command was verified.
    DeviceReleased,
    /// A protected operation was authorised.
    OperationAuthorized,
}

impl NoticeKind {
    const fn code(self) -> u8 {
        match self {
            Self::UninstallBlocked => 1,
            Self::Rejected => 2,
            Self::Replay => 3,
            Self::Revoked => 4,
            Self::OperationDenied => 5,
            Self::CliLockedOut => 6,
            Self::CliAuthFailed => 7,
            Self::GroupStopCodeUsed => 8,
            Self::DailyCodeUsed => 9,
            Self::CliPasswordUsed => 10,
            Self::DeviceReleased => 11,
            Self::OperationAuthorized => 12,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::UninstallBlocked),
            2 => Some(Self::Rejected),
            3 => Some(Self::Replay),
            4 => Some(Self::Revoked),
            5 => Some(Self::OperationDenied),
            6 => Some(Self::CliLockedOut),
            7 => Some(Self::CliAuthFailed),
            8 => Some(Self::GroupStopCodeUsed),
            9 => Some(Self::DailyCodeUsed),
            10 => Some(Self::CliPasswordUsed),
            11 => Some(Self::DeviceReleased),
            12 => Some(Self::OperationAuthorized),
            _ => None,
        }
    }
}

/// The most notices kept until the service reports them. Later ones are
/// dropped and counted in the oldest kept notice's place.
pub const MAX_NOTICES: usize = 16;

/// The state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// A lower bound on real time, in microseconds since the epoch. It only
    /// rises.
    pub floor: i64,
    /// Redeemed single-use tokens whose end the stored floor has not yet passed.
    pub redeemed: Vec<Redeemed>,
    /// The open session.
    pub session: Option<OpenSession>,
    /// Notices not yet reported.
    pub notices: Vec<Notice>,
    /// Server-revoked unlock token nonces whose retention horizon has not yet
    /// passed (#222). Refused offline even for reusable diagnostics tokens.
    pub revoked: Vec<Redeemed>,
    /// Server-revoked nonces persisted locally awaiting confirmation back to
    /// the server on the next check-in (#222).
    pub pending_revocation_acks: Vec<[u8; 16]>,
    /// Redeemed offline daily codes `(UtcDay, Operation)` (#222 C).
    pub daily_used: Vec<DailyUse>,
    /// Highest UTC calendar day seen by daily-code verification (monotonic
    /// high-water mark preventing wall-clock rollback replay).
    pub daily_high_water: Option<i64>,
    /// Persistent brute-force lockout state for Mechanisms B/C/D (#222).
    pub lockout: PersistedLockout,
    /// Verified server-signed release command for unmanaged uninstall (#222).
    pub release: Option<DeviceRelease>,
}

impl State {
    /// Raises the floor to `to` if that is higher. Returns whether it rose.
    pub fn raise_floor(&mut self, to: i64) -> bool {
        if to > self.floor {
            self.floor = to;
            true
        } else {
            false
        }
    }

    /// Whether `nonce` was redeemed.
    pub fn was_redeemed(&self, nonce: &[u8; 16]) -> bool {
        self.redeemed.iter().any(|r| &r.nonce == nonce)
    }

    /// Whether `nonce` was revoked by the server.
    pub fn was_revoked(&self, nonce: &[u8; 16]) -> bool {
        self.revoked.iter().any(|r| &r.nonce == nonce)
    }

    /// Drops redeemed and revoked entries whose end is at or before
    /// `stored_floor`: the floor alone now rejects them (ADR 0018 rule 3,
    /// pruning). Pass the floor as it is *on disk*, never one not yet written.
    pub fn prune(&mut self, stored_floor: i64) {
        self.redeemed.retain(|r| r.expires > stored_floor);
        self.revoked.retain(|r| r.expires > stored_floor);
        if self.release.is_some_and(|rel| rel.expires <= stored_floor) {
            self.release = None;
        }
        if stored_floor > 0 {
            let floor_day = stored_floor.div_euclid(86_400 * 1_000_000);
            self.prune_daily_days(floor_day);
        }
    }

    /// Advances the daily-code high-water day and drops entries strictly older
    /// than `effective - 2` days.
    pub fn prune_daily_days(&mut self, today_unix_days: i64) {
        let effective = match self.daily_high_water {
            Some(hw) if hw >= today_unix_days => hw,
            _ => {
                self.daily_high_water = Some(today_unix_days);
                today_unix_days
            }
        };
        let cutoff = effective.saturating_sub(2);
        self.daily_used.retain(|u| u.unix_days > cutoff);
    }

    /// Whether `(day, op)` was already redeemed or falls at/below the pruned
    /// high-water cutoff (`daily_high_water - 2`).
    #[must_use]
    pub fn was_daily_used(&self, day: UtcDay, op: Operation) -> bool {
        let unix_days = day.to_unix_days();
        if let Some(hw) = self.daily_high_water
            && unix_days <= hw.saturating_sub(2)
        {
            return true;
        }
        let op_bit = op.bit();
        self.daily_used
            .iter()
            .any(|u| u.unix_days == unix_days && u.op_bit == op_bit)
    }

    /// Records `(day, op)` as redeemed durably.
    ///
    /// # Errors
    ///
    /// [`StateError::Full`] if [`MAX_DAILY_USES`] entries are already kept.
    pub fn record_daily_use(&mut self, day: UtcDay, op: Operation) -> Result<(), StateError> {
        if self.daily_used.len() >= MAX_DAILY_USES {
            return Err(StateError::Full);
        }
        let unix_days = day.to_unix_days();
        if self.daily_high_water.is_none_or(|hw| unix_days > hw) {
            self.daily_high_water = Some(unix_days);
        }
        self.daily_used.push(DailyUse {
            unix_days,
            op_bit: op.bit(),
        });
        Ok(())
    }

    /// Records `token` as redeemed and its session as open.
    ///
    /// # Errors
    ///
    /// [`StateError::Full`] if [`MAX_REDEEMED`] entries are kept already.
    pub fn redeem(&mut self, session: OpenSession) -> Result<(), StateError> {
        if self.redeemed.len() >= MAX_REDEEMED {
            return Err(StateError::Full);
        }
        self.redeemed.push(session.token);
        self.session = Some(session);
        Ok(())
    }

    /// Marks `nonce` as server-revoked (persisted in `revoked` until
    /// `retain_until` so it cannot be redeemed offline later, #222) and queues
    /// it in `pending_revocation_acks` for check-in confirmation. Returns
    /// `Ok(true)` if newly added, `Ok(false)` if already recorded.
    ///
    /// # Errors
    ///
    /// [`StateError::Full`] if [`MAX_REDEEMED`] revoked entries are already
    /// stored.
    pub fn revoke_nonce(&mut self, nonce: [u8; 16], retain_until: i64) -> Result<bool, StateError> {
        if !self.pending_revocation_acks.contains(&nonce)
            && self.pending_revocation_acks.len() < MAX_PENDING_ACKS
        {
            self.pending_revocation_acks.push(nonce);
        }
        if self.was_revoked(&nonce) {
            return Ok(false);
        }
        if self.revoked.len() >= MAX_REDEEMED {
            return Err(StateError::Full);
        }
        self.revoked.push(Redeemed {
            nonce,
            expires: retain_until,
        });
        Ok(true)
    }

    /// Removes acknowledged revocation nonces from `pending_revocation_acks`.
    pub fn ack_revocations(&mut self, nonces: &[[u8; 16]]) {
        self.pending_revocation_acks.retain(|n| !nonces.contains(n));
    }

    /// Whether a verified, unexpired release command permitting tokenless
    /// unmanaged uninstall is active at trusted time `effective_now`.
    #[must_use]
    pub fn has_valid_unmanaged_release(
        &self,
        effective_now: i64,
        policy_allows_unmanaged: bool,
    ) -> bool {
        let Some(rel) = self.release else {
            return false;
        };
        (rel.allow_without_token || policy_allows_unmanaged)
            && effective_now >= rel.issued_at
            && effective_now < rel.expires
            && rel.expires > self.floor
    }

    /// Queues a notice for the service; the oldest are kept when full.
    pub fn notice(&mut self, notice: Notice) {
        if self.notices.len() < MAX_NOTICES {
            self.notices.push(notice);
        }
    }

    /// The canonical bytes (version 2).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + (self.redeemed.len() + self.revoked.len()) * 24 + 27);
        out.push(VERSION);
        out.extend_from_slice(&self.floor.to_be_bytes());
        let n = u16::try_from(self.redeemed.len().min(MAX_REDEEMED)).unwrap_or(0);
        out.extend_from_slice(&n.to_be_bytes());
        for r in self.redeemed.iter().take(MAX_REDEEMED) {
            put_entry(&mut out, r);
        }
        match &self.session {
            None => out.push(0),
            Some(s) => {
                out.push(1);
                put_entry(&mut out, &s.token);
                out.extend_from_slice(&s.ops.to_be_bytes());
                out.extend_from_slice(&s.max_micros.to_be_bytes());
            }
        }
        let n = self.notices.len().min(MAX_NOTICES);
        out.push(u8::try_from(n).unwrap_or(0));
        for notice in self.notices.iter().take(n) {
            out.push(notice.kind.code());
            out.push(notice.detail);
            out.extend_from_slice(&notice.at.to_be_bytes());
        }
        // --- Version 2 sections ---
        let n_rev = u16::try_from(self.revoked.len().min(MAX_REDEEMED)).unwrap_or(0);
        out.extend_from_slice(&n_rev.to_be_bytes());
        for r in self.revoked.iter().take(MAX_REDEEMED) {
            put_entry(&mut out, r);
        }
        let n_ack = self.pending_revocation_acks.len().min(MAX_PENDING_ACKS);
        out.push(u8::try_from(n_ack).unwrap_or(0));
        for nonce in self.pending_revocation_acks.iter().take(n_ack) {
            out.extend_from_slice(nonce);
        }
        match self.daily_high_water {
            None => out.push(0),
            Some(hw) => {
                out.push(1);
                out.extend_from_slice(&hw.to_be_bytes());
            }
        }
        let n_daily = self.daily_used.len().min(MAX_DAILY_USES);
        out.push(u8::try_from(n_daily).unwrap_or(0));
        for d in self.daily_used.iter().take(n_daily) {
            out.extend_from_slice(&d.unix_days.to_be_bytes());
            out.extend_from_slice(&d.op_bit.to_be_bytes());
        }
        let n_fail = self.lockout.failures.len().min(MAX_LOCKOUT_FAILURES);
        out.push(u8::try_from(n_fail).unwrap_or(0));
        for &ts in self.lockout.failures.iter().take(n_fail) {
            out.extend_from_slice(&ts.to_be_bytes());
        }
        match self.lockout.locked_until_floor {
            None => out.push(0),
            Some(until) => {
                out.push(1);
                out.extend_from_slice(&until.to_be_bytes());
            }
        }
        out.extend_from_slice(&self.lockout.consecutive_lockouts.to_be_bytes());
        match self.lockout.last_remote_reset_id {
            None => out.push(0),
            Some(id) => {
                out.push(1);
                out.extend_from_slice(id.as_bytes());
            }
        }
        match self.release {
            None => out.push(0),
            Some(rel) => {
                out.push(1);
                out.extend_from_slice(&rel.nonce);
                out.extend_from_slice(&rel.issued_at.to_be_bytes());
                out.extend_from_slice(&rel.expires.to_be_bytes());
                out.push(u8::from(rel.allow_without_token));
            }
        }
        out
    }

    /// Decodes [`Self::encode`]'s bytes (supporting both v1 and v2 records).
    ///
    /// # Errors
    ///
    /// [`StateError::Malformed`] for anything else.
    pub fn decode(bytes: &[u8]) -> Result<Self, StateError> {
        let mut r = Reader(bytes);
        let version = r.u8()?;
        if version != VERSION_1 && version != VERSION {
            return Err(StateError::Malformed);
        }
        let floor = r.i64()?;
        let n = usize::from(u16::from_be_bytes(r.array()?));
        if n > MAX_REDEEMED {
            return Err(StateError::Malformed);
        }
        let mut redeemed = Vec::with_capacity(n);
        for _ in 0..n {
            redeemed.push(r.entry()?);
        }
        let session = match r.u8()? {
            0 => None,
            1 => {
                let token = r.entry()?;
                let ops = u16::from_be_bytes(r.array()?);
                let max_micros = r.i64()?;
                Some(OpenSession {
                    token,
                    ops,
                    max_micros,
                })
            }
            _ => return Err(StateError::Malformed),
        };
        let n = usize::from(r.u8()?);
        if n > MAX_NOTICES {
            return Err(StateError::Malformed);
        }
        let mut notices = Vec::with_capacity(n);
        for _ in 0..n {
            let kind = NoticeKind::from_code(r.u8()?).ok_or(StateError::Malformed)?;
            let detail = r.u8()?;
            let at = r.i64()?;
            notices.push(Notice { kind, detail, at });
        }

        if version == VERSION_1 {
            if !r.0.is_empty() {
                return Err(StateError::Malformed);
            }
            return Ok(Self {
                floor,
                redeemed,
                session,
                notices,
                ..Self::default()
            });
        }

        // --- Version 2 sections ---
        let n_rev = usize::from(u16::from_be_bytes(r.array()?));
        if n_rev > MAX_REDEEMED {
            return Err(StateError::Malformed);
        }
        let mut revoked = Vec::with_capacity(n_rev);
        for _ in 0..n_rev {
            revoked.push(r.entry()?);
        }
        let n_ack = usize::from(r.u8()?);
        if n_ack > MAX_PENDING_ACKS {
            return Err(StateError::Malformed);
        }
        let mut pending_revocation_acks = Vec::with_capacity(n_ack);
        for _ in 0..n_ack {
            pending_revocation_acks.push(r.array()?);
        }
        let daily_high_water = match r.u8()? {
            0 => None,
            1 => Some(r.i64()?),
            _ => return Err(StateError::Malformed),
        };
        let n_daily = usize::from(r.u8()?);
        if n_daily > MAX_DAILY_USES {
            return Err(StateError::Malformed);
        }
        let mut daily_used = Vec::with_capacity(n_daily);
        for _ in 0..n_daily {
            let unix_days = r.i64()?;
            let op_bit = u16::from_be_bytes(r.array()?);
            daily_used.push(DailyUse { unix_days, op_bit });
        }
        let n_fail = usize::from(r.u8()?);
        if n_fail > MAX_LOCKOUT_FAILURES {
            return Err(StateError::Malformed);
        }
        let mut failures = Vec::with_capacity(n_fail);
        for _ in 0..n_fail {
            failures.push(r.i64()?);
        }
        let locked_until_floor = match r.u8()? {
            0 => None,
            1 => Some(r.i64()?),
            _ => return Err(StateError::Malformed),
        };
        let consecutive_lockouts = u32::from_be_bytes(r.array()?);
        let last_remote_reset_id = match r.u8()? {
            0 => None,
            1 => Some(Uuid7::from_bytes(r.array()?).ok_or(StateError::Malformed)?),
            _ => return Err(StateError::Malformed),
        };
        let release = match r.u8()? {
            0 => None,
            1 => {
                let nonce = r.array()?;
                let issued_at = r.i64()?;
                let expires = r.i64()?;
                let allow_without_token = match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(StateError::Malformed),
                };
                Some(DeviceRelease {
                    nonce,
                    issued_at,
                    expires,
                    allow_without_token,
                })
            }
            _ => return Err(StateError::Malformed),
        };
        if !r.0.is_empty() {
            return Err(StateError::Malformed);
        }
        Ok(Self {
            floor,
            redeemed,
            session,
            notices,
            revoked,
            pending_revocation_acks,
            daily_used,
            daily_high_water,
            lockout: PersistedLockout {
                failures,
                locked_until_floor,
                consecutive_lockouts,
                last_remote_reset_id,
            },
            release,
        })
    }
}

fn put_entry(out: &mut Vec<u8>, r: &Redeemed) {
    out.extend_from_slice(&r.nonce);
    out.extend_from_slice(&r.expires.to_be_bytes());
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn array<const N: usize>(&mut self) -> Result<[u8; N], StateError> {
        let (head, rest) = self
            .0
            .split_first_chunk::<N>()
            .ok_or(StateError::Malformed)?;
        self.0 = rest;
        Ok(*head)
    }

    fn u8(&mut self) -> Result<u8, StateError> {
        Ok(self.array::<1>()?[0])
    }

    fn i64(&mut self) -> Result<i64, StateError> {
        Ok(i64::from_be_bytes(self.array()?))
    }

    fn entry(&mut self) -> Result<Redeemed, StateError> {
        Ok(Redeemed {
            nonce: self.array()?,
            expires: self.i64()?,
        })
    }
}

/// The state cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateError {
    /// The bytes are not a state record.
    Malformed,
    /// No room for another redeemed or revoked entry.
    Full,
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "the break-glass state is malformed",
            Self::Full => "too many unexpired break-glass state entries",
        })
    }
}

impl std::error::Error for StateError {}

/// The lock file that serialises updates between the service and the
/// command-line unlock (the installer's custom action).
pub const LOCK_FILE: &str = "tamper.lock";

/// Reads and writes the sealed state through a [`RecordSlot`]. Every
/// change goes through [`Self::update`], which holds an exclusive lock on
/// [`LOCK_FILE`] from the read to the write, so the service and a
/// command-line unlock never overwrite each other's changes.
#[derive(Debug)]
pub struct StateStore {
    slot: Box<dyn RecordSlot>,
    protector: Box<dyn Protector>,
    lock: PathBuf,
}

impl StateStore {
    /// The store in `slot`, sealed by `protector`, serialised by the lock
    /// file at `lock`.
    pub fn new(slot: Box<dyn RecordSlot>, protector: Box<dyn Protector>, lock: PathBuf) -> Self {
        Self {
            slot,
            protector,
            lock,
        }
    }

    /// The file store at `dir`/[`STATE_FILE`], locked by `dir`/[`LOCK_FILE`].
    ///
    /// # Errors
    ///
    /// The I/O error if `dir` cannot be created.
    pub fn in_dir(dir: &Path, protector: Box<dyn Protector>) -> io::Result<Self> {
        Ok(Self::new(
            Box::new(crate::policy_cache::FileSlot::new(dir.join(STATE_FILE))?),
            protector,
            dir.join(LOCK_FILE),
        ))
    }

    /// Loads the state, lets `change` modify it, and writes it back if
    /// `change` returned `Ok`, all under the lock. Entries the stored floor
    /// already rejects are pruned first.
    ///
    /// # Errors
    ///
    /// The I/O error (nothing is written), or `change`'s own error
    /// (nothing is written either).
    pub fn update<T, E: From<io::Error>>(
        &self,
        change: impl FnOnce(&mut State) -> Result<T, E>,
    ) -> Result<T, E> {
        let _lock = self.lock_exclusive()?;
        let mut state = self.load()?;
        let stored_floor = state.floor;
        state.prune(stored_floor);
        let out = change(&mut state)?;
        self.save(&state)?;
        Ok(out)
    }

    fn lock_exclusive(&self) -> io::Result<std::fs::File> {
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&self.lock)?;
        lock.lock()?;
        Ok(lock)
    }

    /// The stored state, or the default if none was ever written.
    ///
    /// # Errors
    ///
    /// The I/O error, or [`io::ErrorKind::InvalidData`] for a state that
    /// does not unseal or decode.
    pub fn load(&self) -> io::Result<State> {
        let Some(sealed) = self.slot.read()? else {
            return Ok(State::default());
        };
        let plain = self.protector.unprotect(&sealed, STATE_PURPOSE)?;
        State::decode(&plain).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// Writes `state` durably. The old state is unchanged on error.
    fn save(&self, state: &State) -> io::Result<()> {
        let sealed = self.protector.protect(&state.encode(), STATE_PURPOSE)?;
        self.slot.write(&sealed)
    }
}
