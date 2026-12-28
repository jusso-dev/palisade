//! `palisade-agent --unlock-stop=<token>` and `--unlock-uninstall=<token>`:
//! redeeming an unlock token from the command line (#222).
//!
//! The installer runs these as SYSTEM before it stops the service: for an
//! upgrade or repair (`stop`), and for removal (`uninstall`), with the
//! token from its hidden `UNLOCK_TOKEN` property (or `ALLOW_UNINSTALL`).
//! An administrator can run them by hand too. The steps:
//!
//! 1. If the device is not enrolled, tamper protection is not on (there is
//!    no trust set to verify a token against), so the operation is allowed
//!    without a token.
//! 2. Otherwise the token is verified and redeemed against the protected
//!    state ([`super::redeem`]) under the state lock, and the session is
//!    written **before** anything acts on it.
//! 3. The running service is told to take the session up, which offers
//!    `STOP` (see [`super::Guard`]).
//!
//! A refusal is left in the state as a notice, which the service reports
//! as an event (`uninstall.blocked`, `unlock.rejected`,
//! `unlock.replay_rejected`): this process has no event pipeline. The
//! token never appears in output or errors.

use std::{fmt, io, path::Path};

use palisade_proto::{
    events::Timestamp,
    pki::{daily_code::DeviceSecret, unlock::Operation},
};
use zeroize::Zeroizing;

use super::{
    events::rejection_code,
    redeem::{
        BreakGlassCredential, BreakGlassPolicy, Device, RedeemError, redeem, redeem_with_mechanism,
    },
    state::{Notice, NoticeKind, StateStore},
};

/// The longest token text accepted on the command line.
pub const MAX_TOKEN_TEXT: usize = palisade_proto::pki::unlock::MAX_TEXT_LEN;

/// A token as typed, never printed, wiped when dropped. It may be empty:
/// the installer passes its property whether or not it was set.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenText(Zeroizing<String>);

impl TokenText {
    /// Wraps `text` (trimmed). `None` if it is longer than
    /// [`MAX_TOKEN_TEXT`] or holds anything but ASCII letters, digits,
    /// hyphens and spaces.
    pub fn new(text: &str) -> Option<Self> {
        let t = text.trim();
        (t.len() <= MAX_TOKEN_TEXT
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b' '))
        .then(|| Self(Zeroizing::new(t.to_owned())))
    }

    /// The text.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for TokenText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TokenText(<{} bytes>)", self.0.len())
    }
}

/// What the unlock did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The device is not enrolled: nothing is protected, so the operation
    /// is allowed.
    NotProtected,
    /// The credential was redeemed, and the session opened for the service.
    Unlocked,
    /// The device holds a verified server-signed release command with
    /// `uninstall.allow_without_token_when_unmanaged` permitted, so clean
    /// uninstallation is allowed without a separate token (#222).
    Released,
}

/// Why the unlock failed. Carries no token text.
#[derive(Debug)]
pub enum UnlockError {
    /// The token was refused.
    Refused(RedeemError),
    /// No token was given, and the device is protected.
    NoToken,
    /// A downgrade (`ALLOWDOWNGRADE=1`) requires an enrolled device with a
    /// verified signed downgrade token; unsigned downgrades are always refused
    /// (#57).
    DowngradeRequiresSignedToken,
    /// The identity or state could not be read or written. Fails closed.
    Io(io::Error),
}

impl fmt::Display for UnlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(e) => e.fmt(f),
            Self::NoToken => f.write_str(
                "tamper protection is on: an unlock token is required (UNLOCK_TOKEN=...)",
            ),
            Self::DowngradeRequiresSignedToken => f.write_str(
                "ALLOWDOWNGRADE=1 requires a verified signed downgrade token (UNLOCK_TOKEN=...) \
                 against an enrolled device's trust set; unsigned downgrades are refused",
            ),
            Self::Io(e) => write!(f, "cannot check the unlock token: {e}"),
        }
    }
}

impl std::error::Error for UnlockError {}

impl From<io::Error> for UnlockError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Redeems `text` for `op`. `device` is `Ok(None)` if the device is not
/// enrolled. `now` is the wall clock (ADR 0018 rule 3: the floor and the
/// redeemed list bound what a changed clock can do).
///
/// [`Operation::Downgrade`] always requires a verified signed downgrade token
/// even when the device is not enrolled (#57).
///
/// # Errors
///
/// [`UnlockError`]; a refusal is also left as a notice in the state.
pub fn unlock(
    store: &StateStore,
    device: io::Result<Option<Device>>,
    text: &TokenText,
    op: Operation,
    now: Timestamp,
) -> Result<Outcome, UnlockError> {
    let Some(device) = device? else {
        if op == Operation::Downgrade {
            return Err(UnlockError::DowngradeRequiresSignedToken);
        }
        return Ok(Outcome::NotProtected);
    };
    let at = now.unix_micros();
    let blocked = |s: &mut super::State, kind, detail| {
        s.notice(Notice { kind, detail, at });
        if op == Operation::Uninstall && kind != NoticeKind::UninstallBlocked {
            s.notice(Notice {
                kind: NoticeKind::UninstallBlocked,
                detail: 0,
                at,
            });
        }
    };
    // A refusal is recorded (and written) before it is returned.
    store.update(|s| {
        if text.expose().is_empty() {
            let effective_now = at.max(s.floor);
            if op == Operation::Uninstall && s.has_valid_unmanaged_release(effective_now, false) {
                s.notice(Notice {
                    kind: NoticeKind::OperationAuthorized,
                    detail: op.index(),
                    at,
                });
                return Ok(Ok(Outcome::Released));
            }
            blocked(s, NoticeKind::UninstallBlocked, 0);
            return Ok(Err(if op == Operation::Downgrade {
                UnlockError::DowngradeRequiresSignedToken
            } else {
                UnlockError::NoToken
            }));
        }
        match redeem(s, text.expose(), &device, now, op) {
            Ok(_) => Ok(Ok(Outcome::Unlocked)),
            Err(e) => {
                let (kind, detail) = match e {
                    RedeemError::Revoked => (NoticeKind::Revoked, 0),
                    RedeemError::Replay => (NoticeKind::Replay, 0),
                    RedeemError::NotAllowed(denied) => {
                        (NoticeKind::OperationDenied, denied.index())
                    }
                    RedeemError::Rejected(r) => (NoticeKind::Rejected, rejection_code(Some(r))),
                    _ => (NoticeKind::Rejected, 0),
                };
                blocked(s, kind, detail);
                Ok::<_, io::Error>(Err(UnlockError::Refused(e)))
            }
        }
    })?
}

/// Whether `store` currently holds what [`unlock`] accepts for `op`: an open,
/// unexpired break-glass session, or for an uninstall the server's release of
/// the device, which needs no token. Used by `--deregister-uninstall` so an
/// enrolled device can only be deregistered after an authorised uninstall
/// unlock.
///
/// # Errors
///
/// Any I/O or sealing error reading the protected break-glass state.
pub fn has_authorized_session(
    store: &StateStore,
    op: Operation,
    now: Timestamp,
) -> io::Result<bool> {
    let state = store.load()?;
    let effective_now = now.unix_micros().max(state.floor);
    let released =
        op == Operation::Uninstall && state.has_valid_unmanaged_release(effective_now, false);
    Ok(released
        || state.session.is_some_and(|session| {
            session.ops & op.bit() != 0
                && session.token.expires > effective_now
                && !state.was_revoked(&session.token.nonce)
        }))
}

/// Redeems any `#222` break-glass credential (Mechanism A, B, C, or D) for any
/// of the 8 protected operations against `store`, recording audit notices
/// durably for the service to report.
///
/// # Errors
///
/// [`UnlockError`] on I/O error or refused credential.
#[allow(clippy::too_many_arguments)]
pub fn unlock_with_mechanism(
    store: &StateStore,
    device: io::Result<Option<(Device, Option<DeviceSecret>)>>,
    credential: BreakGlassCredential<'_>,
    policy: &BreakGlassPolicy,
    op: Operation,
    now: Timestamp,
) -> Result<Outcome, UnlockError> {
    let Some((device, daily_secret)) = device? else {
        return Ok(Outcome::NotProtected);
    };
    let at = now.unix_micros();
    store.update(|s| {
        match redeem_with_mechanism(
            s,
            credential,
            &device,
            daily_secret.as_ref(),
            policy,
            now,
            op,
        ) {
            Ok(_) => Ok(Ok(Outcome::Unlocked)),
            Err(e) => {
                match e {
                    RedeemError::Revoked => s.notice(Notice {
                        kind: NoticeKind::Revoked,
                        detail: 0,
                        at,
                    }),
                    RedeemError::Replay => s.notice(Notice {
                        kind: NoticeKind::Replay,
                        detail: op.index(),
                        at,
                    }),
                    RedeemError::Rejected(r) => s.notice(Notice {
                        kind: NoticeKind::Rejected,
                        detail: rejection_code(Some(r)),
                        at,
                    }),
                    RedeemError::NotAllowed(denied) => s.notice(Notice {
                        kind: NoticeKind::OperationDenied,
                        detail: denied.index(),
                        at,
                    }),
                    RedeemError::Malformed(_) | RedeemError::MechanismDisabled => {
                        s.notice(Notice {
                            kind: NoticeKind::Rejected,
                            detail: 0,
                            at,
                        });
                    }
                    // Local credential failure/lockout notices were already queued
                    // by `redeem_with_mechanism`.
                    RedeemError::InvalidCredential
                    | RedeemError::LockedOut { .. }
                    | RedeemError::State(_)
                    | RedeemError::RandomFailed => {}
                }
                if op == Operation::Uninstall {
                    s.notice(Notice {
                        kind: NoticeKind::UninstallBlocked,
                        detail: 0,
                        at,
                    });
                }
                Ok::<_, io::Error>(Err(UnlockError::Refused(e)))
            }
        }
    })?
}

/// The device this agent enrolled as, with its trust set accepted at `now`
/// (as the comms subsystem does at start), or `None` if not enrolled.
///
/// # Errors
///
/// An identity that exists but cannot be read, unsealed or checked.
pub fn enrolled_device(
    data_dir: &Path,
    protector: Box<dyn crate::policy_cache::Protector>,
    now: Timestamp,
) -> io::Result<Option<Device>> {
    Ok(enrolled_device_with_secret(data_dir, protector, now)?.map(|(device, _)| device))
}

/// Loads both the enrolled [`Device`] and its sealed 256-bit offline
/// daily-code [`DeviceSecret`] (#222 Mechanism C), if provisioned.
///
/// # Errors
///
/// An identity that exists but cannot be read, unsealed or checked.
pub fn enrolled_device_with_secret(
    data_dir: &Path,
    protector: Box<dyn crate::policy_cache::Protector>,
    now: Timestamp,
) -> io::Result<Option<(Device, Option<DeviceSecret>)>> {
    let store = crate::comms::identity::IdentityStore::new(data_dir, protector);
    let Some(identity) = store.load()? else {
        return Ok(None);
    };
    device_with_secret(&identity, now).map(Some)
}

pub(crate) fn device_with_secret(
    identity: &crate::comms::identity::Identity,
    now: Timestamp,
) -> io::Result<(Device, Option<DeviceSecret>)> {
    let (_, trust) = crate::comms::anchor_of(identity, now)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let daily_secret = identity
        .daily_code_secret
        .as_ref()
        .map(|s| DeviceSecret::from_bytes(**s));
    Ok((
        Device {
            device: identity.device,
            tenant: identity.tenant,
            trust,
        },
        daily_secret,
    ))
}
