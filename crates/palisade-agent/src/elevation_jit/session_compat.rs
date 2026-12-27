//! Agent-side opt-in compatibility runtimes (#158):
//!
//! 1. **Session-wide temporary admin** ([`SessionAdminRuntime`]):
//!    - Explicitly opt-in (`enabled: false` by default).
//!    - Hard-stamped `e8_compliant = false` on every active session & event.
//!    - Tamper-protected HMAC-SHA256 chained journal ([`CompatJournal`]) that
//!      records `Intent` before OS membership changes and `Done` after, so a
//!      crash or reboot at any step is reconciled cleanly on startup.
//!    - 60-second watchdog (`WATCHDOG_INTERVAL_SECS`) verifying expiry,
//!      emitting T-5m/T-1m warnings, enforcing teardown + removal verification,
//!      and raising cleanup-failure alerts if removal fails.
//!    - Implements [`crate::privilege::guard::ActorOracle`] so privileged-group
//!      protection stays active during the session (and tamper-guard stays
//!      enforced).
//!    - Supports `ElevationMechanism::BrokerMintedToken` (preferred when
//!      available without mutating group membership) and
//!      `ElevationMechanism::LocalGroupMembership` (`BUILTIN\Administrators`).
//!
//! 2. **One-time ephemeral local admin account** ([`EphemeralAdminRuntime`]):
//!    - Explicitly opt-in (`enabled: false` by default).
//!    - Hard-stamped `e8_compliant = false` on every grant & event.
//!    - Generates `palisade-elev-<random>` with a random `>= 32`-character
//!      complex password wrapped in [`Zeroizing<String>`] (never logged).
//!    - Enforces per-file targets ONLY (rejects session-wide / bulk targets).
//!    - Links every event to the requesting user SID for attribution.
//!    - Automatic disable + delete on process exit or expiry, plus startup
//!      crash-recovery orphan sweep covering `palisade-elev-*` and
//!      `palisade-tmp-*` accounts.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use super::GrantTarget;
use crate::policy_cache::Protector;
use crate::privilege::guard::{Actor, ActorOracle};
use crate::privilege::{AccountError, EPHEMERAL_ACCOUNT_PREFIX, LocalAccounts};

/// Canonical SID of `BUILTIN\Administrators`.
pub const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
/// Watchdog re-check cadence in seconds (#158).
pub const WATCHDOG_INTERVAL_SECS: u64 = 60;
/// Secondary orphan prefix recognized during startup cleanup sweeps (#158).
pub const LEGACY_EPHEMERAL_PREFIX: &str = "palisade-tmp-";
/// Minimum complex password length for ephemeral admin accounts (#158).
pub const MIN_EPHEMERAL_PASSWORD_LEN: usize = 32;
/// Maximum single extension duration: 1 hour.
pub const MAX_EXTENSION_SECS: u64 = 3_600;
/// Maximum session-admin duration: 24 hours.
pub const MAX_SESSION_DURATION_SECS: u64 = 24 * 3_600;
/// Minimum session-admin duration: 2 minutes.
pub const MIN_SESSION_DURATION_SECS: u64 = 120;
/// Journal file name in the agent state directory.
pub const COMPAT_JOURNAL_FILE: &str = "compat-elevation-journal";
/// Sealed MAC key file name in the agent state directory.
pub const COMPAT_JOURNAL_KEY_FILE: &str = "compat-elevation-journal.key";
/// Protector purpose for the journal MAC key.
pub const COMPAT_KEY_PURPOSE: &[u8] = b"palisade-compat-elevation-journal-v1";

/// Mechanism used to grant session-wide elevation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElevationMechanism {
    /// Preferred: broker mints elevated tokens for new processes in the
    /// session without mutating local group membership (#158 design note).
    BrokerMintedToken,
    /// Fallback: temporarily adds and removes the user SID in
    /// `BUILTIN\Administrators` via [`LocalAccounts`].
    LocalGroupMembership,
}

/// Journal operation recorded before and after OS state changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatOp {
    /// Adding a user SID to `BUILTIN\Administrators`.
    AddAdminMember,
    /// Removing a user SID from `BUILTIN\Administrators`.
    RemoveAdminMember,
    /// Creating an ephemeral local admin account.
    CreateEphemeral,
    /// Disabling an ephemeral local admin account.
    DisableEphemeral,
    /// Deleting an ephemeral local admin account and its profile.
    DeleteEphemeral,
}

/// One tamper-sealed entry in [`CompatJournal`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "entry", rename_all = "snake_case")]
pub enum CompatJournalEntry {
    /// Recorded *before* performing an OS mutation.
    Intent {
        /// Monotonic sequence number.
        seq: u64,
        /// Operation kind.
        op: CompatOp,
        /// Grant ID.
        grant_id: String,
        /// User SID or ephemeral account name.
        subject: String,
        /// Scheduled expiry timestamp (UTC seconds).
        expires_at: i64,
        /// Always `false` for compatibility modes.
        e8_compliant: bool,
        /// Intent timestamp (UTC seconds).
        at: i64,
    },
    /// Recorded *after* the OS mutation finishes.
    Done {
        /// Matching intent sequence number.
        seq: u64,
        /// Whether the OS call succeeded.
        ok: bool,
        /// Optional error text when `ok == false`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
        /// Completion timestamp (UTC seconds).
        at: i64,
    },
}

/// Errors opening or appending to [`CompatJournal`].
#[derive(Debug)]
pub enum CompatJournalError {
    /// File system I/O error.
    Io(io::Error),
    /// Tampered journal line or missing key.
    Tampered {
        /// 1-based line number (`0` when key is missing for an existing journal).
        line: usize,
    },
    /// Malformed line.
    Malformed {
        /// 1-based line number.
        line: usize,
    },
}

impl fmt::Display for CompatJournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "compat elevation journal: {e}"),
            Self::Tampered { line } => {
                write!(
                    f,
                    "compat elevation journal line {line} failed MAC verification"
                )
            }
            Self::Malformed { line } => {
                write!(f, "compat elevation journal line {line} is malformed")
            }
        }
    }
}

impl std::error::Error for CompatJournalError {}

impl From<io::Error> for CompatJournalError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

fn hmac_chain(key: &[u8; 32], prev: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for (i, k) in key.iter().enumerate() {
        if let (Some(a), Some(b)) = (ipad.get_mut(i), opad.get_mut(i)) {
            *a ^= k;
            *b ^= k;
        }
    }
    let inner = Sha256::new()
        .chain_update(ipad)
        .chain_update(prev)
        .chain_update(msg)
        .finalize();
    Sha256::new()
        .chain_update(opad)
        .chain_update(inner)
        .finalize()
        .into()
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn decode_hex_32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(text.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

struct JournalState {
    entries: Vec<CompatJournalEntry>,
    last_mac: [u8; 32],
    next_seq: u64,
}

/// Append-only, HMAC-SHA256 chained crash-recovery journal for compatibility
/// elevation modes (#158).
pub struct CompatJournal {
    path: Option<PathBuf>,
    key: Zeroizing<[u8; 32]>,
    state: Mutex<JournalState>,
}

impl fmt::Debug for CompatJournal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompatJournal")
            .field("path", &self.path)
            .finish()
    }
}

impl CompatJournal {
    /// Creates an in-memory journal for tests.
    #[must_use]
    pub fn in_memory(key: [u8; 32]) -> Self {
        Self {
            path: None,
            key: Zeroizing::new(key),
            state: Mutex::new(JournalState {
                entries: Vec::new(),
                last_mac: [0; 32],
                next_seq: 1,
            }),
        }
    }

    /// Opens or creates a tamper-protected journal in `dir`, sealing its MAC
    /// key with `protector`.
    ///
    /// # Errors
    ///
    /// Returns [`CompatJournalError`] on I/O error or MAC tampering.
    pub fn open(
        dir: &Path,
        protector: &dyn Protector,
        random: impl Fn(&mut [u8]) -> io::Result<()>,
    ) -> Result<Self, CompatJournalError> {
        fs::create_dir_all(dir)?;
        let key_path = dir.join(COMPAT_JOURNAL_KEY_FILE);
        let journal_path = dir.join(COMPAT_JOURNAL_FILE);
        let key = match fs::read(&key_path) {
            Ok(sealed) => {
                let plain = Zeroizing::new(protector.unprotect(&sealed, COMPAT_KEY_PURPOSE)?);
                let arr: [u8; 32] = plain.as_slice().try_into().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "compat journal key malformed")
                })?;
                arr
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if journal_path.exists() {
                    return Err(CompatJournalError::Tampered { line: 0 });
                }
                let mut k = Zeroizing::new([0u8; 32]);
                random(k.as_mut_slice())?;
                fs::write(
                    &key_path,
                    protector.protect(k.as_slice(), COMPAT_KEY_PURPOSE)?,
                )?;
                *k
            }
            Err(e) => return Err(e.into()),
        };

        let journal = Self {
            path: Some(journal_path),
            key: Zeroizing::new(key),
            state: Mutex::new(JournalState {
                entries: Vec::new(),
                last_mac: [0; 32],
                next_seq: 1,
            }),
        };
        journal.load()?;
        Ok(journal)
    }

    fn lock(&self) -> MutexGuard<'_, JournalState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn load(&self) -> Result<(), CompatJournalError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let text = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e.into()),
        };
        let mut st = self.lock();
        for (idx, line) in text.lines().enumerate() {
            let line_no = idx + 1;
            if line.is_empty() {
                continue;
            }
            let (body, mac_hex) = line
                .rsplit_once('\t')
                .ok_or(CompatJournalError::Malformed { line: line_no })?;
            let mac =
                decode_hex_32(mac_hex).ok_or(CompatJournalError::Malformed { line: line_no })?;
            if hmac_chain(&self.key, &st.last_mac, body.as_bytes()) != mac {
                return Err(CompatJournalError::Tampered { line: line_no });
            }
            let entry: CompatJournalEntry = serde_json::from_str(body)
                .map_err(|_| CompatJournalError::Malformed { line: line_no })?;
            if let CompatJournalEntry::Intent { seq, .. } = &entry {
                st.next_seq = st.next_seq.max(seq.saturating_add(1));
            }
            st.entries.push(entry);
            st.last_mac = mac;
        }
        Ok(())
    }

    /// Appends an `Intent` entry and returns its sequence number.
    ///
    /// # Errors
    ///
    /// Returns [`CompatJournalError::Io`] if persisting to disk fails.
    pub fn record_intent(
        &self,
        op: CompatOp,
        grant_id: &str,
        subject: &str,
        expires_at: i64,
        at: i64,
    ) -> Result<u64, CompatJournalError> {
        let mut st = self.lock();
        let seq = st.next_seq;
        st.next_seq = st.next_seq.saturating_add(1);
        let entry = CompatJournalEntry::Intent {
            seq,
            op,
            grant_id: grant_id.to_owned(),
            subject: subject.to_owned(),
            expires_at,
            e8_compliant: false,
            at,
        };
        self.append_locked(&mut st, entry)?;
        Ok(seq)
    }

    /// Appends a `Done` entry matching a previously recorded `Intent`.
    ///
    /// # Errors
    ///
    /// Returns [`CompatJournalError::Io`] if persisting to disk fails.
    pub fn record_done(
        &self,
        seq: u64,
        ok: bool,
        error: Option<String>,
        at: i64,
    ) -> Result<(), CompatJournalError> {
        let mut st = self.lock();
        self.append_locked(&mut st, CompatJournalEntry::Done { seq, ok, error, at })
    }

    fn append_locked(
        &self,
        st: &mut JournalState,
        entry: CompatJournalEntry,
    ) -> Result<(), CompatJournalError> {
        let body = serde_json::to_string(&entry)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let mac = hmac_chain(&self.key, &st.last_mac, body.as_bytes());
        if let Some(path) = &self.path {
            let mut file = OpenOptions::new().create(true).append(true).open(path)?;
            writeln!(file, "{body}\t{}", encode_hex(&mac))?;
            file.sync_all()?;
        }
        st.entries.push(entry);
        st.last_mac = mac;
        Ok(())
    }

    /// Returns a snapshot of all journal entries.
    #[must_use]
    pub fn entries(&self) -> Vec<CompatJournalEntry> {
        self.lock().entries.clone()
    }
}

/// Audit or alert event emitted by agent compatibility runtimes.
///
/// Always hard-stamped `e8_compliant = false`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatAgentEvent {
    /// Event kind (e.g. `session_admin.activated`, `session_admin.warning`,
    /// `session_admin.cleanup_failed`, `ephemeral_admin.orphan_deleted`).
    pub event_type: String,
    /// Grant ID (or `"orphan_sweep"`).
    pub grant_id: String,
    /// Attributed requesting user SID (if known).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_sid: Option<String>,
    /// Ephemeral local account name, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_account: Option<String>,
    /// Always `false` for compatibility modes.
    pub e8_compliant: bool,
    /// Whether this event represents an operator-actionable cleanup failure alert.
    pub is_cleanup_failure_alert: bool,
    /// UTC timestamp.
    pub occurred_at: i64,
    /// Human-readable detail.
    pub detail: String,
}

/// Errors from agent compatibility runtimes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompatRuntimeError {
    /// Opt-in compatibility mode is disabled (default).
    ModeDisabled(&'static str),
    /// Invalid request or duration.
    InvalidRequest(String),
    /// A session-admin grant is already active for this user.
    AlreadyActiveForUser,
    /// Session or ephemeral grant not found.
    NotFound,
    /// Maximum extensions reached.
    ExtensionLimitReached,
    /// User self-end is disabled for this session.
    SelfEndNotAllowed,
    /// Ephemeral admin accounts require a single per-file target.
    PerFileTargetRequired,
    /// Underlying OS account operation failed.
    Os(String),
    /// Journal persistence error.
    Journal(String),
}

impl fmt::Display for CompatRuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ModeDisabled(m) => write!(f, "{m} compatibility mode is disabled"),
            Self::InvalidRequest(m) => write!(f, "invalid request: {m}"),
            Self::AlreadyActiveForUser => write!(f, "session admin already active for user"),
            Self::NotFound => write!(f, "compatibility grant not found"),
            Self::ExtensionLimitReached => write!(f, "maximum extensions reached"),
            Self::SelfEndNotAllowed => write!(f, "user self-end is not permitted"),
            Self::PerFileTargetRequired => {
                write!(f, "ephemeral admin requires a per-file target")
            }
            Self::Os(m) => write!(f, "OS operation failed: {m}"),
            Self::Journal(m) => write!(f, "journal error: {m}"),
        }
    }
}

impl std::error::Error for CompatRuntimeError {}

/// Parameters for activating a session-wide temporary admin grant on the agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionAdminActivation {
    /// Grant ID.
    pub grant_id: String,
    /// Target user SID.
    pub user_sid: String,
    /// Approved duration in seconds (`120..=86_400`).
    pub duration_secs: u64,
    /// Maximum extensions allowed (`0..=5`).
    pub extensions_max: u8,
    /// Whether the user may end the session early.
    pub user_can_end_early: bool,
    /// Whether temporary admin membership survives workstation screen lock.
    pub preserve_during_screen_lock: bool,
    /// Terminate processes launched under the session at teardown.
    pub terminate_session_processes_at_end: bool,
    /// Force logoff on teardown.
    pub force_logoff_at_end: bool,
    /// Warning thresholds before expiry (default `[300, 60]`).
    pub warn_before_expiry_secs: Vec<u64>,
    /// Elevation mechanism (broker token or local Administrators group).
    pub mechanism: ElevationMechanism,
}

/// Live state of an active session-wide temporary admin grant on the agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveSessionAdmin {
    /// Grant ID.
    pub grant_id: String,
    /// User SID.
    pub user_sid: String,
    /// Activation timestamp (UTC seconds).
    pub started_at: i64,
    /// Expiry timestamp (UTC seconds).
    pub expires_at: i64,
    /// Extensions used so far.
    pub extensions_used: u8,
    /// Maximum extensions allowed.
    pub extensions_max: u8,
    /// User self-end enabled.
    pub user_can_end_early: bool,
    /// Preserve membership during screen lock.
    pub preserve_during_screen_lock: bool,
    /// Kill elevated processes on teardown.
    pub terminate_session_processes_at_end: bool,
    /// Force logoff on teardown.
    pub force_logoff_at_end: bool,
    /// Warning thresholds in seconds.
    pub warn_before_expiry_secs: Vec<u64>,
    /// Mechanism used.
    pub mechanism: ElevationMechanism,
    /// Always `true`: privileged-group protection stays enforced.
    pub privileged_group_protection_enforced: bool,
    /// Always `true`: tamper-guard stays enforced.
    pub tamper_guard_enforced: bool,
    /// Always `false`: non-compliant with ASD E8-RAP.
    pub e8_compliant: bool,
}

struct SessionState {
    enabled: bool,
    active: BTreeMap<String, ActiveSessionAdmin>,
    emitted_warnings: BTreeSet<(String, u64)>,
    events: Vec<CompatAgentEvent>,
}

/// Agent-side runtime for Compatibility Mode A (session-wide temporary admin).
///
/// Implements [`ActorOracle`] so [`crate::privilege::guard::Guard`] treats
/// users inside an active session-admin grant as Palisade-elevated actors and
/// continues reverting unauthorized privileged-group modifications!
pub struct SessionAdminRuntime {
    accounts: Arc<dyn LocalAccounts>,
    journal: Arc<CompatJournal>,
    state: Mutex<SessionState>,
}

impl fmt::Debug for SessionAdminRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionAdminRuntime")
            .field("journal", &self.journal)
            .finish_non_exhaustive()
    }
}

impl SessionAdminRuntime {
    /// Creates a new session-admin runtime. Disabled (`enabled = false`) by
    /// default until explicitly opted in.
    #[must_use]
    pub fn new(accounts: Arc<dyn LocalAccounts>, journal: Arc<CompatJournal>) -> Self {
        Self {
            accounts,
            journal,
            state: Mutex::new(SessionState {
                enabled: false,
                active: BTreeMap::new(),
                emitted_warnings: BTreeSet::new(),
                events: Vec::new(),
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, SessionState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Explicitly enables or disables session-admin compatibility mode.
    pub fn set_enabled(&self, enabled: bool) {
        self.lock().enabled = enabled;
    }

    /// Returns whether session-admin compatibility mode is enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.lock().enabled
    }

    /// Activates a session-wide temporary admin grant, journalling `Intent`
    /// before mutating `BUILTIN\Administrators` and `Done` after.
    ///
    /// # Errors
    ///
    /// Returns [`CompatRuntimeError`] if mode is disabled, duration is out of
    /// bounds, user already has an active session, or OS/journal fails.
    pub fn activate(
        &self,
        req: SessionAdminActivation,
        now_secs: i64,
    ) -> Result<ActiveSessionAdmin, CompatRuntimeError> {
        let mut st = self.lock();
        if !st.enabled {
            return Err(CompatRuntimeError::ModeDisabled("session_admin"));
        }
        if !(MIN_SESSION_DURATION_SECS..=MAX_SESSION_DURATION_SECS).contains(&req.duration_secs) {
            return Err(CompatRuntimeError::InvalidRequest(format!(
                "duration_secs must be within {MIN_SESSION_DURATION_SECS}..={MAX_SESSION_DURATION_SECS}"
            )));
        }
        if st
            .active
            .values()
            .any(|s| s.user_sid.eq_ignore_ascii_case(&req.user_sid))
        {
            return Err(CompatRuntimeError::AlreadyActiveForUser);
        }
        let dur_i64 = i64::try_from(req.duration_secs)
            .map_err(|_| CompatRuntimeError::InvalidRequest("duration overflow".to_owned()))?;
        let expires_at = now_secs.saturating_add(dur_i64);

        if req.mechanism == ElevationMechanism::LocalGroupMembership {
            let seq = self
                .journal
                .record_intent(
                    CompatOp::AddAdminMember,
                    &req.grant_id,
                    &req.user_sid,
                    expires_at,
                    now_secs,
                )
                .map_err(|e| CompatRuntimeError::Journal(e.to_string()))?;
            match self.accounts.add_member(ADMINISTRATORS_SID, &req.user_sid) {
                Ok(()) => {
                    let _ = self.journal.record_done(seq, true, None, now_secs);
                }
                Err(err) => {
                    let _ = self
                        .journal
                        .record_done(seq, false, Some(err.to_string()), now_secs);
                    return Err(CompatRuntimeError::Os(err.to_string()));
                }
            }
        }

        let active = ActiveSessionAdmin {
            grant_id: req.grant_id.clone(),
            user_sid: req.user_sid.clone(),
            started_at: now_secs,
            expires_at,
            extensions_used: 0,
            extensions_max: req.extensions_max,
            user_can_end_early: req.user_can_end_early,
            preserve_during_screen_lock: req.preserve_during_screen_lock,
            terminate_session_processes_at_end: req.terminate_session_processes_at_end,
            force_logoff_at_end: req.force_logoff_at_end,
            warn_before_expiry_secs: req.warn_before_expiry_secs,
            mechanism: req.mechanism,
            privileged_group_protection_enforced: true,
            tamper_guard_enforced: true,
            e8_compliant: false,
        };
        st.active.insert(req.grant_id.clone(), active.clone());
        st.events.push(CompatAgentEvent {
            event_type: "session_admin.activated".to_owned(),
            grant_id: req.grant_id,
            user_sid: Some(req.user_sid),
            ephemeral_account: None,
            e8_compliant: false,
            is_cleanup_failure_alert: false,
            occurred_at: now_secs,
            detail: format!(
                "session admin activated via {:?} (duration={}s, tamper_guard=enforced, priv_group_guard=enforced)",
                req.mechanism, req.duration_secs
            ),
        });
        Ok(active)
    }

    /// Extends an active session-admin grant within `extensions_max` and `<= 1h`.
    ///
    /// # Errors
    ///
    /// Returns [`CompatRuntimeError::ExtensionLimitReached`] or
    /// [`CompatRuntimeError::InvalidRequest`].
    pub fn extend(
        &self,
        grant_id: &str,
        additional_secs: u64,
        now_secs: i64,
    ) -> Result<ActiveSessionAdmin, CompatRuntimeError> {
        let mut st = self.lock();
        let Some(session) = st.active.get_mut(grant_id) else {
            return Err(CompatRuntimeError::NotFound);
        };
        if now_secs >= session.expires_at {
            return Err(CompatRuntimeError::InvalidRequest(
                "session has already expired".to_owned(),
            ));
        }
        if session.extensions_used >= session.extensions_max {
            return Err(CompatRuntimeError::ExtensionLimitReached);
        }
        if !(60..=MAX_EXTENSION_SECS).contains(&additional_secs) {
            return Err(CompatRuntimeError::InvalidRequest(format!(
                "extension must be between 60s and {MAX_EXTENSION_SECS}s"
            )));
        }
        let add_i64 = i64::try_from(additional_secs)
            .map_err(|_| CompatRuntimeError::InvalidRequest("extension overflow".to_owned()))?;
        session.expires_at = session.expires_at.saturating_add(add_i64);
        session.extensions_used = session.extensions_used.saturating_add(1);
        let out = session.clone();
        st.events.push(CompatAgentEvent {
            event_type: "session_admin.extended".to_owned(),
            grant_id: out.grant_id.clone(),
            user_sid: Some(out.user_sid.clone()),
            ephemeral_account: None,
            e8_compliant: false,
            is_cleanup_failure_alert: false,
            occurred_at: now_secs,
            detail: format!(
                "extended +{additional_secs}s ({}/{})",
                out.extensions_used, out.extensions_max
            ),
        });
        Ok(out)
    }

    /// Ends an active session early at the user's request (`End now`).
    ///
    /// # Errors
    ///
    /// Returns [`CompatRuntimeError::SelfEndNotAllowed`] if `user_can_end_early`
    /// is `false`.
    pub fn user_end(&self, grant_id: &str, now_secs: i64) -> Result<bool, CompatRuntimeError> {
        let session = {
            let mut st = self.lock();
            let Some(s) = st.active.get(grant_id) else {
                return Err(CompatRuntimeError::NotFound);
            };
            if !s.user_can_end_early {
                return Err(CompatRuntimeError::SelfEndNotAllowed);
            }
            st.active.remove(grant_id)
        };
        if let Some(s) = session {
            Ok(self.teardown_session(&s, "ended by user", now_secs))
        } else {
            Err(CompatRuntimeError::NotFound)
        }
    }

    /// Handles a workstation screen-lock event for `user_sid`: tears down the
    /// session immediately unless `preserve_during_screen_lock` is `true`.
    pub fn on_screen_lock(&self, user_sid: &str, now_secs: i64) -> Vec<String> {
        let to_end: Vec<ActiveSessionAdmin> = {
            let mut st = self.lock();
            let ids: Vec<String> = st
                .active
                .values()
                .filter(|s| {
                    s.user_sid.eq_ignore_ascii_case(user_sid) && !s.preserve_during_screen_lock
                })
                .map(|s| s.grant_id.clone())
                .collect();
            ids.into_iter()
                .filter_map(|id| st.active.remove(&id))
                .collect()
        };
        let mut ended = Vec::new();
        for s in to_end {
            self.teardown_session(
                &s,
                "screen locked (preserve_during_screen_lock=false)",
                now_secs,
            );
            ended.push(s.grant_id);
        }
        ended
    }

    /// Force-revokes an active session-admin grant and runs forced teardown.
    pub fn revoke(&self, grant_id: &str, reason: &str, now_secs: i64) -> bool {
        let session = self.lock().active.remove(grant_id);
        match session {
            Some(s) => self.teardown_session(&s, reason, now_secs),
            None => false,
        }
    }

    /// 60-second watchdog tick: emits T-5m / T-1m warnings and tears down any
    /// expired session-admin grants with removal verification.
    pub fn watchdog_tick(&self, now_secs: i64) -> Vec<CompatAgentEvent> {
        let mut expired = Vec::new();
        let mut new_warnings = Vec::new();
        {
            let mut st = self.lock();
            let expired_ids: Vec<String> = st
                .active
                .values()
                .filter(|s| now_secs >= s.expires_at)
                .map(|s| s.grant_id.clone())
                .collect();
            for id in expired_ids {
                if let Some(s) = st.active.remove(&id) {
                    expired.push(s);
                }
            }

            let active_snapshot: Vec<ActiveSessionAdmin> = st.active.values().cloned().collect();
            for s in active_snapshot {
                let remaining = u64::try_from((s.expires_at - now_secs).max(0)).unwrap_or(0);
                for &threshold in &s.warn_before_expiry_secs {
                    if remaining <= threshold
                        && st.emitted_warnings.insert((s.grant_id.clone(), threshold))
                    {
                        for sess_id in self.accounts.sessions_of(&s.user_sid) {
                            let _ = self.accounts.notify_session(
                                sess_id,
                                "Temporary admin expiring",
                                &format!("Temporary admin ends in {remaining} seconds"),
                            );
                        }
                        let ev = CompatAgentEvent {
                            event_type: "session_admin.warning".to_owned(),
                            grant_id: s.grant_id.clone(),
                            user_sid: Some(s.user_sid.clone()),
                            ephemeral_account: None,
                            e8_compliant: false,
                            is_cleanup_failure_alert: false,
                            occurred_at: now_secs,
                            detail: format!("T-{threshold}s warning (remaining={remaining}s)"),
                        };
                        st.events.push(ev.clone());
                        new_warnings.push(ev);
                    }
                }
            }
        }

        for s in expired {
            self.teardown_session(&s, "session expired", now_secs);
        }
        new_warnings
    }

    /// Crash-recovery reconciliation run on agent startup (#158): replays the
    /// tamper-protected journal and ensures no crashed or rebooted session
    /// leaves a user in `BUILTIN\Administrators`.
    pub fn reconcile_on_startup(&self, now_secs: i64) -> Vec<CompatAgentEvent> {
        let entries = self.journal.entries();
        let mut completed_removals: BTreeSet<String> = BTreeSet::new();
        let mut additions: BTreeMap<String, (String, i64)> = BTreeMap::new();
        let mut done_map: BTreeMap<u64, bool> = BTreeMap::new();

        for entry in &entries {
            if let CompatJournalEntry::Done { seq, ok, .. } = entry {
                done_map.insert(*seq, *ok);
            }
        }
        for entry in &entries {
            if let CompatJournalEntry::Intent {
                seq,
                op,
                grant_id,
                subject,
                expires_at,
                ..
            } = entry
            {
                match op {
                    CompatOp::AddAdminMember => {
                        // Even if the agent crashed before Done was written, the
                        // OS call may have succeeded — always reconcile!
                        additions.insert(grant_id.clone(), (subject.clone(), *expires_at));
                    }
                    CompatOp::RemoveAdminMember if done_map.get(seq).copied() == Some(true) => {
                        completed_removals.insert(grant_id.clone());
                    }
                    _ => {}
                }
            }
        }

        let mut reconciled_events = Vec::new();
        for (grant_id, (user_sid, _expires_at)) in additions {
            if completed_removals.contains(&grant_id) {
                continue;
            }
            // Any un-removed journaled addition is cleaned up on startup so a
            // crash or reboot can never leave the user as an administrator.
            let synth = ActiveSessionAdmin {
                grant_id,
                user_sid,
                started_at: now_secs,
                expires_at: now_secs,
                extensions_used: 0,
                extensions_max: 0,
                user_can_end_early: true,
                preserve_during_screen_lock: false,
                terminate_session_processes_at_end: true,
                force_logoff_at_end: false,
                warn_before_expiry_secs: Vec::new(),
                mechanism: ElevationMechanism::LocalGroupMembership,
                privileged_group_protection_enforced: true,
                tamper_guard_enforced: true,
                e8_compliant: false,
            };
            self.teardown_session(&synth, "startup crash-recovery reconciliation", now_secs);
            if let Some(ev) = self.lock().events.last().cloned() {
                reconciled_events.push(ev);
            }
        }
        reconciled_events
    }

    fn teardown_session(&self, session: &ActiveSessionAdmin, reason: &str, now_secs: i64) -> bool {
        let mut cleanup_ok = true;
        let mut failure_detail: Option<String> = None;

        if session.mechanism == ElevationMechanism::LocalGroupMembership {
            let seq = self.journal.record_intent(
                CompatOp::RemoveAdminMember,
                &session.grant_id,
                &session.user_sid,
                session.expires_at,
                now_secs,
            );
            match self
                .accounts
                .remove_member(ADMINISTRATORS_SID, &session.user_sid)
            {
                Ok(()) => {
                    // Verify removal against the OS group membership!
                    let still_member = match self.accounts.members(ADMINISTRATORS_SID) {
                        Ok(members) => members
                            .iter()
                            .any(|m| m.sid.eq_ignore_ascii_case(&session.user_sid)),
                        Err(e) => {
                            cleanup_ok = false;
                            failure_detail = Some(format!("post-removal verify failed: {e}"));
                            true
                        }
                    };
                    if still_member {
                        cleanup_ok = false;
                        if failure_detail.is_none() {
                            failure_detail = Some(
                                "user SID still present in Administrators after removal".to_owned(),
                            );
                        }
                    }
                    if let Ok(s) = seq {
                        let _ = self.journal.record_done(
                            s,
                            cleanup_ok,
                            failure_detail.clone(),
                            now_secs,
                        );
                    }
                }
                Err(err) => {
                    cleanup_ok = false;
                    failure_detail = Some(err.to_string());
                    if let Ok(s) = seq {
                        let _ = self
                            .journal
                            .record_done(s, false, Some(err.to_string()), now_secs);
                    }
                }
            }
        }

        if session.terminate_session_processes_at_end {
            let _ = self.accounts.kill_elevated_processes(&session.user_sid);
        }
        if session.force_logoff_at_end {
            for sess_id in self.accounts.sessions_of(&session.user_sid) {
                let _ = self.accounts.logoff_session(sess_id);
            }
        }

        let ev = if cleanup_ok {
            CompatAgentEvent {
                event_type: "session_admin.torn_down".to_owned(),
                grant_id: session.grant_id.clone(),
                user_sid: Some(session.user_sid.clone()),
                ephemeral_account: None,
                e8_compliant: false,
                is_cleanup_failure_alert: false,
                occurred_at: now_secs,
                detail: format!("teardown verified ({reason})"),
            }
        } else {
            CompatAgentEvent {
                event_type: "session_admin.cleanup_failed".to_owned(),
                grant_id: session.grant_id.clone(),
                user_sid: Some(session.user_sid.clone()),
                ephemeral_account: None,
                e8_compliant: false,
                is_cleanup_failure_alert: true,
                occurred_at: now_secs,
                detail: format!(
                    "ALERT: failed to clean up temporary admin ({reason}): {}",
                    failure_detail.unwrap_or_else(|| "unknown error".to_owned())
                ),
            }
        };
        self.lock().events.push(ev);
        cleanup_ok
    }

    /// Returns all currently active session-admin grants.
    #[must_use]
    pub fn active_sessions(&self) -> Vec<ActiveSessionAdmin> {
        self.lock().active.values().cloned().collect()
    }

    /// Returns all recorded compatibility events (`e8_compliant == false`).
    #[must_use]
    pub fn events(&self) -> Vec<CompatAgentEvent> {
        self.lock().events.clone()
    }
}

impl ActorOracle for SessionAdminRuntime {
    fn palisade_elevated(&self, actor: &Actor) -> bool {
        let Some(sid) = actor.user_sid.as_deref() else {
            return false;
        };
        self.lock()
            .active
            .values()
            .any(|s| s.user_sid.eq_ignore_ascii_case(sid))
    }

    fn support_token_active(&self) -> bool {
        false
    }
}

// ============================================================================
// Compatibility Mode B: One-time ephemeral local admin account
// ============================================================================

/// OS seam for creating, disabling, deleting, and listing ephemeral local
/// admin accounts.
pub trait EphemeralAccountBackend: Send + Sync {
    /// Creates a local user account with `password` and adds it to
    /// `BUILTIN\Administrators`.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError`] on OS failure.
    fn create_admin_account(&self, account_name: &str, password: &str) -> Result<(), AccountError>;
    /// Disables the local user account.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError`] on OS failure.
    fn disable_account(&self, account_name: &str) -> Result<(), AccountError>;
    /// Deletes the local user account and its user profile.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError`] on OS failure.
    fn delete_account_and_profile(&self, account_name: &str) -> Result<(), AccountError>;
    /// Lists existing local account names (used for startup orphan sweeps and
    /// post-deletion verification).
    ///
    /// # Errors
    ///
    /// Returns [`AccountError`] on OS failure.
    fn list_local_account_names(&self) -> Result<Vec<String>, AccountError>;
}

/// In-memory [`EphemeralAccountBackend`] for deterministic tests.
#[derive(Debug, Default)]
pub struct MockEphemeralAccounts {
    inner: Mutex<MockEphemeralState>,
}

#[derive(Debug, Default)]
struct MockEphemeralState {
    accounts: BTreeMap<String, (bool, usize)>,
    fail_delete: BTreeSet<String>,
}

impl MockEphemeralAccounts {
    /// Seeds an orphaned account (simulating a pre-crash leftover).
    pub fn seed_orphan(&self, account_name: &str) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .accounts
            .insert(account_name.to_owned(), (true, 32));
    }

    /// Forces `delete_account_and_profile` to fail for `account_name`.
    pub fn fail_delete(&self, account_name: &str) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .fail_delete
            .insert(account_name.to_owned());
    }

    /// Returns whether `account_name` currently exists.
    #[must_use]
    pub fn exists(&self, account_name: &str) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .accounts
            .contains_key(account_name)
    }
}

impl EphemeralAccountBackend for MockEphemeralAccounts {
    fn create_admin_account(&self, account_name: &str, password: &str) -> Result<(), AccountError> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .accounts
            .insert(account_name.to_owned(), (true, password.len()));
        Ok(())
    }

    fn disable_account(&self, account_name: &str) -> Result<(), AccountError> {
        let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((enabled, _)) = st.accounts.get_mut(account_name) {
            *enabled = false;
            Ok(())
        } else {
            Err(AccountError::NotFound(account_name.to_owned()))
        }
    }

    fn delete_account_and_profile(&self, account_name: &str) -> Result<(), AccountError> {
        let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if st.fail_delete.contains(account_name) {
            return Err(AccountError::AccessDenied(format!(
                "simulated delete failure for {account_name}"
            )));
        }
        st.accounts.remove(account_name);
        Ok(())
    }

    fn list_local_account_names(&self) -> Result<Vec<String>, AccountError> {
        Ok(self
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .accounts
            .keys()
            .cloned()
            .collect())
    }
}

/// Generates a cryptographically random complex password of at least 32
/// characters guaranteed to contain uppercase, lowercase, digits, and symbols.
///
/// Wrapped in [`Zeroizing<String>`] so memory is wiped when dropped.
///
/// # Errors
///
/// Returns [`io::Error`] if the entropy source fails.
pub fn generate_complex_password(
    min_len: usize,
    random: impl Fn(&mut [u8]) -> io::Result<()>,
) -> io::Result<Zeroizing<String>> {
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const DIGIT: &[u8] = b"23456789";
    const SYMBOL: &[u8] = b"!@#$%^&*()-_=+[]{}";
    const ALL: &[u8] =
        b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*()-_=+[]{}";

    let len = min_len.max(MIN_EPHEMERAL_PASSWORD_LEN);
    let mut raw = Zeroizing::new(vec![0u8; len]);
    random(raw.as_mut_slice())?;

    let mut chars = Vec::with_capacity(len);
    for (idx, &b) in raw.iter().enumerate() {
        let alphabet = match idx {
            0 => UPPER,
            1 => LOWER,
            2 => DIGIT,
            3 => SYMBOL,
            _ => ALL,
        };
        let pick = alphabet[usize::from(b) % alphabet.len()];
        chars.push(char::from(pick));
    }
    let pwd: String = chars.into_iter().collect();
    Ok(Zeroizing::new(pwd))
}

/// Active one-time ephemeral local admin account on the endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveEphemeralAccount {
    /// Grant ID.
    pub grant_id: String,
    /// Generated local account name (`palisade-elev-<random>`).
    pub account_name: String,
    /// Attributed requesting user SID.
    pub requesting_user_sid: String,
    /// Per-file target matcher.
    pub target: GrantTarget,
    /// Provision timestamp (UTC seconds).
    pub created_at: i64,
    /// Expiry timestamp (UTC seconds).
    pub expires_at: i64,
    /// Always `false`: non-compliant with ASD E8-RAP.
    pub e8_compliant: bool,
}

/// Provisioning output returned exclusively to the broker launch path
/// (never logged or serialized).
pub struct ProvisionedEphemeral {
    /// Non-sensitive metadata about the provisioned account.
    pub account: ActiveEphemeralAccount,
    /// One-time password wiped on drop; never displayed or logged.
    pub password: Zeroizing<String>,
}

struct EphemeralState {
    enabled: bool,
    active: BTreeMap<String, ActiveEphemeralAccount>,
    events: Vec<CompatAgentEvent>,
}

/// Agent-side runtime for Compatibility Mode B (one-time ephemeral local admin
/// account, #158).
pub struct EphemeralAdminRuntime {
    backend: Arc<dyn EphemeralAccountBackend>,
    journal: Arc<CompatJournal>,
    state: Mutex<EphemeralState>,
}

impl fmt::Debug for EphemeralAdminRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralAdminRuntime")
            .field("journal", &self.journal)
            .finish_non_exhaustive()
    }
}

impl EphemeralAdminRuntime {
    /// Creates a new ephemeral admin runtime (disabled by default).
    #[must_use]
    pub fn new(backend: Arc<dyn EphemeralAccountBackend>, journal: Arc<CompatJournal>) -> Self {
        Self {
            backend,
            journal,
            state: Mutex::new(EphemeralState {
                enabled: false,
                active: BTreeMap::new(),
                events: Vec::new(),
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, EphemeralState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Explicitly enables or disables ephemeral one-time admin account mode.
    pub fn set_enabled(&self, enabled: bool) {
        self.lock().enabled = enabled;
    }

    /// Returns the exact lowercase local account names currently provisioned by
    /// this runtime (empty when ephemeral-admin mode is disabled).
    #[must_use]
    pub fn active_account_names(&self) -> BTreeSet<String> {
        let st = self.lock();
        if !st.enabled {
            return BTreeSet::new();
        }
        st.active
            .values()
            .map(|a| a.account_name.to_ascii_lowercase())
            .collect()
    }

    /// Provisions a one-time ephemeral local admin account for a single
    /// per-file target using `random` for the account suffix and complex
    /// password.
    ///
    /// # Errors
    ///
    /// Returns [`CompatRuntimeError::ModeDisabled`] if disabled,
    /// [`CompatRuntimeError::PerFileTargetRequired`] for non-per-file targets,
    /// or OS/journal errors.
    pub fn provision(
        &self,
        grant_id: &str,
        requesting_user_sid: &str,
        target: GrantTarget,
        duration_secs: u64,
        now_secs: i64,
        random: impl Fn(&mut [u8]) -> io::Result<()>,
    ) -> Result<ProvisionedEphemeral, CompatRuntimeError> {
        if !self.lock().enabled {
            return Err(CompatRuntimeError::ModeDisabled("ephemeral_admin"));
        }
        if !target.is_single_file_or_app() || target.contains_path_only() {
            return Err(CompatRuntimeError::PerFileTargetRequired);
        }
        if !(60..=MAX_SESSION_DURATION_SECS).contains(&duration_secs) {
            return Err(CompatRuntimeError::InvalidRequest(
                "ephemeral duration must be between 60s and 24h".to_owned(),
            ));
        }

        let mut suffix_bytes = [0u8; 4];
        random(&mut suffix_bytes)
            .map_err(|e| CompatRuntimeError::Os(format!("entropy failed: {e}")))?;
        let account_name = format!("{EPHEMERAL_ACCOUNT_PREFIX}{}", encode_hex(&suffix_bytes));
        let password = generate_complex_password(MIN_EPHEMERAL_PASSWORD_LEN, &random)
            .map_err(|e| CompatRuntimeError::Os(format!("password generation failed: {e}")))?;
        let dur_i64 = i64::try_from(duration_secs)
            .map_err(|_| CompatRuntimeError::InvalidRequest("duration overflow".to_owned()))?;
        let expires_at = now_secs.saturating_add(dur_i64);

        let seq = self
            .journal
            .record_intent(
                CompatOp::CreateEphemeral,
                grant_id,
                &account_name,
                expires_at,
                now_secs,
            )
            .map_err(|e| CompatRuntimeError::Journal(e.to_string()))?;

        match self.backend.create_admin_account(&account_name, &password) {
            Ok(()) => {
                let _ = self.journal.record_done(seq, true, None, now_secs);
            }
            Err(err) => {
                let _ = self
                    .journal
                    .record_done(seq, false, Some(err.to_string()), now_secs);
                return Err(CompatRuntimeError::Os(err.to_string()));
            }
        }

        let account = ActiveEphemeralAccount {
            grant_id: grant_id.to_owned(),
            account_name: account_name.clone(),
            requesting_user_sid: requesting_user_sid.to_owned(),
            target,
            created_at: now_secs,
            expires_at,
            e8_compliant: false,
        };
        let mut st = self.lock();
        st.active.insert(grant_id.to_owned(), account.clone());
        st.events.push(CompatAgentEvent {
            event_type: "ephemeral_admin.provisioned".to_owned(),
            grant_id: grant_id.to_owned(),
            user_sid: Some(requesting_user_sid.to_owned()),
            ephemeral_account: Some(account_name),
            e8_compliant: false,
            is_cleanup_failure_alert: false,
            occurred_at: now_secs,
            detail: format!("provisioned one-time account for user {requesting_user_sid}"),
        });
        Ok(ProvisionedEphemeral { account, password })
    }

    /// Disables and deletes the ephemeral account once its process tree exits.
    pub fn on_process_exit(&self, grant_id: &str, now_secs: i64) -> bool {
        let account = self.lock().active.remove(grant_id);
        match account {
            Some(a) => self.cleanup_account(&a, "process tree exited", now_secs),
            None => false,
        }
    }

    /// Periodic tick: disables and deletes any expired ephemeral accounts.
    pub fn tick(&self, now_secs: i64) -> Vec<String> {
        let expired: Vec<ActiveEphemeralAccount> = {
            let mut st = self.lock();
            let ids: Vec<String> = st
                .active
                .values()
                .filter(|a| now_secs >= a.expires_at)
                .map(|a| a.grant_id.clone())
                .collect();
            ids.into_iter()
                .filter_map(|id| st.active.remove(&id))
                .collect()
        };
        let mut cleaned = Vec::new();
        for acct in expired {
            self.cleanup_account(&acct, "grant expired", now_secs);
            cleaned.push(acct.account_name);
        }
        cleaned
    }

    /// Startup crash-recovery orphan sweep (#158): finds any local accounts
    /// matching `palisade-elev-*` or `palisade-tmp-*` (plus un-deleted
    /// journaled accounts), disables + deletes them, verifies removal, and
    /// emits `e8_compliant = false` events (or cleanup-failure alerts).
    pub fn reconcile_orphans_on_startup(&self, now_secs: i64) -> Vec<String> {
        let mut candidates: BTreeSet<String> = BTreeSet::new();
        if let Ok(names) = self.backend.list_local_account_names() {
            for name in names {
                let lower = name.to_ascii_lowercase();
                if lower.starts_with(EPHEMERAL_ACCOUNT_PREFIX)
                    || lower.starts_with(LEGACY_EPHEMERAL_PREFIX)
                {
                    candidates.insert(name);
                }
            }
        }
        for entry in self.journal.entries() {
            if let CompatJournalEntry::Intent {
                op: CompatOp::CreateEphemeral,
                subject,
                ..
            } = entry
                && self
                    .backend
                    .list_local_account_names()
                    .is_ok_and(|all| all.iter().any(|n| n.eq_ignore_ascii_case(&subject)))
            {
                candidates.insert(subject);
            }
        }

        let active_names: BTreeSet<String> = self
            .lock()
            .active
            .values()
            .map(|a| a.account_name.to_ascii_lowercase())
            .collect();

        let mut deleted = Vec::new();
        for name in candidates {
            if active_names.contains(&name.to_ascii_lowercase()) {
                continue;
            }
            let synth = ActiveEphemeralAccount {
                grant_id: "orphan_sweep".to_owned(),
                account_name: name.clone(),
                requesting_user_sid: String::new(),
                target: GrantTarget::Hash {
                    sha256: "0".repeat(64),
                    file_name: None,
                },
                created_at: now_secs,
                expires_at: now_secs,
                e8_compliant: false,
            };
            if self.cleanup_account(&synth, "startup orphan sweep", now_secs) {
                deleted.push(name);
            }
        }
        deleted
    }

    fn cleanup_account(&self, acct: &ActiveEphemeralAccount, reason: &str, now_secs: i64) -> bool {
        let dis_seq = self.journal.record_intent(
            CompatOp::DisableEphemeral,
            &acct.grant_id,
            &acct.account_name,
            acct.expires_at,
            now_secs,
        );
        let disable_res = self.backend.disable_account(&acct.account_name);
        if let Ok(s) = dis_seq {
            let _ = self.journal.record_done(
                s,
                disable_res.is_ok(),
                disable_res.as_ref().err().map(ToString::to_string),
                now_secs,
            );
        }

        let del_seq = self.journal.record_intent(
            CompatOp::DeleteEphemeral,
            &acct.grant_id,
            &acct.account_name,
            acct.expires_at,
            now_secs,
        );
        let delete_res = self.backend.delete_account_and_profile(&acct.account_name);
        let still_present = self
            .backend
            .list_local_account_names()
            .map_or(true, |names| {
                names
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(&acct.account_name))
            });
        let ok = delete_res.is_ok() && !still_present;
        let err_msg = delete_res.err().map(|e| e.to_string()).or_else(|| {
            still_present.then(|| "ephemeral account still exists after deletion".to_owned())
        });
        if let Ok(s) = del_seq {
            let _ = self.journal.record_done(s, ok, err_msg.clone(), now_secs);
        }

        let user_sid =
            (!acct.requesting_user_sid.is_empty()).then(|| acct.requesting_user_sid.clone());
        let ev = if ok {
            CompatAgentEvent {
                event_type: if acct.grant_id == "orphan_sweep" {
                    "ephemeral_admin.orphan_deleted".to_owned()
                } else {
                    "ephemeral_admin.deleted".to_owned()
                },
                grant_id: acct.grant_id.clone(),
                user_sid,
                ephemeral_account: Some(acct.account_name.clone()),
                e8_compliant: false,
                is_cleanup_failure_alert: false,
                occurred_at: now_secs,
                detail: format!("ephemeral account disabled and deleted ({reason})"),
            }
        } else {
            CompatAgentEvent {
                event_type: "ephemeral_admin.cleanup_failed".to_owned(),
                grant_id: acct.grant_id.clone(),
                user_sid,
                ephemeral_account: Some(acct.account_name.clone()),
                e8_compliant: false,
                is_cleanup_failure_alert: true,
                occurred_at: now_secs,
                detail: format!(
                    "ALERT: failed to clean up ephemeral account ({reason}): {}",
                    err_msg.unwrap_or_else(|| "unknown error".to_owned())
                ),
            }
        };
        self.lock().events.push(ev);
        ok
    }

    /// Returns all emitted ephemeral-account events (`e8_compliant == false`).
    #[must_use]
    pub fn events(&self) -> Vec<CompatAgentEvent> {
        self.lock().events.clone()
    }
}
