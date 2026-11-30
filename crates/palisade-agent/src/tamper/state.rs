//! The break-glass state kept in protected storage (ADR 0018's time rules,
//! #222's single-use rule): the trusted-time floor, the redeemed token
//! nonces, and the open unlock session, if any.
//!
//! It is one small file, sealed by a [`Protector`] (machine-scope DPAPI on
//! Windows) under its own purpose, in the agent's SYSTEM-only data folder.
//! A file that is present but does not unseal or decode is an error, never
//! a fresh start: a fresh start would forget which tokens were redeemed.
//!
//! The encoding is fixed-layout and canonical:
//!
//! ```text
//! state    = version:u8 (= 1)
//!            floor:i64                         microseconds since the epoch
//!            n:u16 (0..=MAX_REDEEMED) entry * n
//!            session:u8 (0 | 1) [entry ops:u16 max_micros:i64]
//!            n_notices:u8 (0..=MAX_NOTICES) notice * n_notices
//! entry    = nonce:[u8;16] expires:i64
//! notice   = kind:u8 detail:u8 at:i64
//! ```

use std::{
    fmt,
    fs::OpenOptions,
    io,
    path::{Path, PathBuf},
};

use crate::policy_cache::{Protector, RecordSlot};

/// The protection purpose of the state file.
pub const STATE_PURPOSE: &[u8] = b"palisade-tamper-state-v1";
/// The state file's name in the data folder.
pub const STATE_FILE: &str = "tamper.state";
/// The most redeemed nonces kept. A redemption that would need more, with
/// none old enough to prune, is refused (fail closed).
pub const MAX_REDEEMED: usize = 1024;
const VERSION: u8 = 1;

/// A redeemed token: its nonce, and when it expires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Redeemed {
    /// The token's nonce.
    pub nonce: [u8; 16],
    /// The token's `exp`, in microseconds since the epoch.
    pub expires: i64,
}

/// An unlock session that was opened and not yet recorded as ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenSession {
    /// The token that opened it.
    pub token: Redeemed,
    /// The operations it allows (`palisade_proto::pki::unlock::Operations`
    /// bits).
    pub ops: u16,
    /// The longest the session may last, in microseconds of monotonic time
    /// from when the service takes it up: never more than the token's own
    /// duration, nor than what was left of it when it was redeemed.
    pub max_micros: i64,
}

/// What the command-line unlock leaves for the service to report, since it
/// has no event pipeline of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Notice {
    /// What happened.
    pub kind: NoticeKind,
    /// The [`palisade_proto::pki::unlock::Rejection`] or operation code,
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
}

impl NoticeKind {
    const fn code(self) -> u8 {
        match self {
            Self::UninstallBlocked => 1,
            Self::Rejected => 2,
            Self::Replay => 3,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::UninstallBlocked),
            2 => Some(Self::Rejected),
            3 => Some(Self::Replay),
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
    /// Redeemed tokens whose end the stored floor has not yet passed.
    pub redeemed: Vec<Redeemed>,
    /// The open session.
    pub session: Option<OpenSession>,
    /// Notices not yet reported.
    pub notices: Vec<Notice>,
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

    /// Drops redeemed entries whose end is at or before `stored_floor`: the
    /// floor alone now rejects them (ADR 0018 rule 3, pruning). Pass the
    /// floor as it is *on disk*, never one not yet written.
    pub fn prune(&mut self, stored_floor: i64) {
        self.redeemed.retain(|r| r.expires > stored_floor);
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

    /// Marks `nonce` as revoked (recorded in the redeemed-nonce list until
    /// `retain_until` so it cannot be redeemed offline later, #222). Returns
    /// `Ok(true)` if newly added, `Ok(false)` if already present.
    ///
    /// # Errors
    ///
    /// [`StateError::Full`] if [`MAX_REDEEMED`] entries are already stored.
    pub fn revoke_nonce(&mut self, nonce: [u8; 16], retain_until: i64) -> Result<bool, StateError> {
        if self.was_redeemed(&nonce) {
            return Ok(false);
        }
        if self.redeemed.len() >= MAX_REDEEMED {
            return Err(StateError::Full);
        }
        self.redeemed.push(Redeemed {
            nonce,
            expires: retain_until,
        });
        Ok(true)
    }

    /// Queues a notice for the service; the oldest are kept when full.
    pub fn notice(&mut self, notice: Notice) {
        if self.notices.len() < MAX_NOTICES {
            self.notices.push(notice);
        }
    }

    /// The canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + self.redeemed.len() * 24 + 27);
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
        out
    }

    /// Decodes [`Self::encode`]'s bytes.
    ///
    /// # Errors
    ///
    /// [`StateError::Malformed`] for anything else.
    pub fn decode(bytes: &[u8]) -> Result<Self, StateError> {
        let mut r = Reader(bytes);
        if r.u8()? != VERSION {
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
        if !r.0.is_empty() {
            return Err(StateError::Malformed);
        }
        Ok(Self {
            floor,
            redeemed,
            session,
            notices,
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
    /// No room for another redeemed token.
    Full,
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "the break-glass state is malformed",
            Self::Full => "too many unexpired redeemed tokens",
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
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&self.lock)?;
        lock.lock()?;
        let mut state = self.load()?;
        let stored_floor = state.floor;
        state.prune(stored_floor);
        let out = change(&mut state)?;
        self.save(&state)?;
        Ok(out)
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
