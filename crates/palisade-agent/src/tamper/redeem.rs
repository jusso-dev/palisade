//! Verifying and redeeming an unlock token (#222 mechanism A, ADR 0018
//! rule 3), as one pure function of the token, the device, the clock and
//! the protected [`State`].
//!
//! A token is accepted only if all of these hold:
//!
//! 1. It decodes, and [`UnlockToken::verify`] accepts it for this device
//!    and tenant against the device's trust set at `now`.
//! 2. Its end is after the stored floor, so setting the clock back cannot
//!    revive an expired token.
//! 3. Its nonce is not in the redeemed list (single use).
//! 4. It allows the operation asked for.
//!
//! Redemption then records the nonce and an open-session marker in the
//! state, which the caller writes durably **before** the session takes
//! effect. A single-use token can therefore never be used twice, even
//! across a crash. Only a reusable diagnostics-only token is not recorded.
//!
//! `now` is anchored time when the caller has it, and the wall clock
//! otherwise (an offline-started agent, or the command line), as ADR 0018
//! rule 3 allows: the floor and the nonce list still bound what a changed
//! clock can do.

use std::fmt;

use palisade_proto::{
    events::{HostId, TenantId, Timestamp},
    pki::{
        SkewTolerance, TrustSet,
        unlock::{DecodeError, Operation, Rejection, UnlockToken},
    },
};

use super::state::{OpenSession, Redeemed, State, StateError};

/// What the token is checked against.
#[derive(Debug, Clone)]
pub struct Device {
    /// This device.
    pub device: HostId,
    /// Its tenant.
    pub tenant: TenantId,
    /// Its current trust set.
    pub trust: TrustSet,
}

/// Verifies `text` for `device` at `now` and, if it allows `op`, records
/// it in `state` and returns the session it opens.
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

/// Why a token was not redeemed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedeemError {
    /// It is not a token.
    Malformed(DecodeError),
    /// It failed verification, or the floor shows it has expired.
    Rejected(Rejection),
    /// It was redeemed before.
    Replay,
    /// It does not allow the operation.
    NotAllowed(Operation),
    /// The state has no room for it.
    State(StateError),
}

impl fmt::Display for RedeemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(e) => write!(f, "not an unlock token: {e}"),
            Self::Rejected(r) => write!(f, "the unlock token was refused: {r}"),
            Self::Replay => f.write_str("the unlock token has already been used"),
            Self::NotAllowed(op) => write!(f, "the unlock token does not allow {op}"),
            Self::State(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for RedeemError {}
