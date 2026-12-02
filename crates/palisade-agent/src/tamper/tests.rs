// Tests may index: a panic is a test failure.
#![allow(clippy::indexing_slicing)]

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering},
    },
};

use palisade_core::platform::{Clock, MonotonicTime, UtcTime};
use palisade_proto::{
    events::{HostId, TenantId, Timestamp, Uuid7},
    pki::{
        KeyPurpose, KeyStatus, Kid, SignatureAlgorithm, Signer as _, SoftwareSigner, TrustSet,
        TrustedKey, Validity,
        unlock::{Claims, Operation, Operations, Rejection, UnlockToken},
    },
};

use super::{
    events::{BoundedTamperSink, EndReason, TamperEventKind},
    redeem::{Device, RedeemError, redeem},
    state::{
        MAX_NOTICES, MAX_REDEEMED, Notice, NoticeKind, OpenSession, Redeemed, State, StateError,
        StateStore,
    },
    unlock_cli::{Outcome, TokenText, UnlockError, unlock},
    *,
};
use crate::policy_cache::{MemoryProtector, RecordSlot};

const SECOND: i64 = 1_000_000;
const MINUTE: i64 = 60 * SECOND;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;
/// 2026-11-24T00:00:00Z.
const NOW: i64 = 1_795_478_400_000_000;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "palisade-tamper-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A clock the tests move, shareable across threads.
#[derive(Debug, Default)]
struct TestClock {
    utc: AtomicI64,
    mono: AtomicU64,
}

impl TestClock {
    fn at(utc: i64) -> Arc<Self> {
        Arc::new(Self {
            utc: AtomicI64::new(utc),
            mono: AtomicU64::new(1_000),
        })
    }

    fn advance(&self, micros: i64) {
        self.utc.fetch_add(micros, Ordering::Relaxed);
        self.mono
            .fetch_add(u64::try_from(micros).unwrap(), Ordering::Relaxed);
    }

    fn set_utc(&self, utc: i64) {
        self.utc.store(utc, Ordering::Relaxed);
    }
}

impl Clock for TestClock {
    fn now_utc(&self) -> UtcTime {
        UtcTime(self.utc.load(Ordering::Relaxed))
    }

    fn monotonic(&self) -> MonotonicTime {
        MonotonicTime(self.mono.load(Ordering::Relaxed))
    }
}

/// A protector shared between stores, as DPAPI is between processes.
#[derive(Debug, Clone)]
struct Shared(Arc<MemoryProtector>);

impl crate::policy_cache::Protector for Shared {
    fn protect(&self, d: &[u8], p: &[u8]) -> std::io::Result<Vec<u8>> {
        self.0.protect(d, p)
    }

    fn unprotect(&self, d: &[u8], p: &[u8]) -> std::io::Result<Vec<u8>> {
        self.0.unprotect(d, p)
    }
}

fn uuid(n: u8) -> Uuid7 {
    let mut b = [n; 16];
    b[6] = 0x70 | (n & 0x0f);
    b[8] = 0x80 | (n & 0x3f);
    Uuid7::from_bytes(b).unwrap()
}

fn ts(micros: i64) -> Timestamp {
    Timestamp::from_unix_micros(micros).unwrap()
}

struct Pki {
    signer: SoftwareSigner,
    unlock: Kid,
    device: Device,
}

fn pki() -> Pki {
    let mut signer = SoftwareSigner::new();
    let p384 = SignatureAlgorithm::EcdsaP384Sha384;
    let ed = SignatureAlgorithm::Ed25519;
    let root = signer.generate(KeyPurpose::RootCa, p384).unwrap();
    let unlock = signer.generate(KeyPurpose::UnlockToken, ed).unwrap();
    let year = Validity::new(ts(NOW - 180 * DAY), ts(NOW + 180 * DAY)).unwrap();
    let listed = |kid, alg| {
        TrustedKey::new(
            signer.public_key(&kid).unwrap(),
            signer.purpose(&kid).unwrap(),
            alg,
            KeyStatus::Active,
            year,
        )
        .unwrap()
    };
    let mut trust = TrustSet::new(1, ts(NOW - DAY), &[p384, ed]).unwrap();
    trust.add_trust_key(listed(root, p384)).unwrap();
    trust.add_unlock_key(listed(unlock, ed)).unwrap();
    Pki {
        signer,
        unlock,
        device: Device {
            device: HostId(uuid(1)),
            tenant: TenantId(uuid(2)),
            trust,
        },
    }
}

impl Pki {
    fn token(&self, ops: &[Operation], nonce: u8, lifetime: i64) -> String {
        self.token_with(ops, nonce, NOW - MINUTE, lifetime, true)
    }

    fn token_with(
        &self,
        ops: &[Operation],
        nonce: u8,
        nbf: i64,
        lifetime: i64,
        single_use: bool,
    ) -> String {
        UnlockToken::sign(
            Claims {
                kid: self.unlock,
                device: self.device.device,
                tenant: self.device.tenant,
                ops: Operations::new(ops).unwrap(),
                not_before: ts(nbf),
                expires: ts(nbf + lifetime),
                nonce: [nonce; 16],
                issuer: uuid(3),
                reason: "maintenance".to_owned(),
                ticket: None,
                single_use,
            },
            &self.signer,
        )
        .unwrap()
        .to_text()
    }
}

fn store(dir: &Path, protector: &Shared) -> StateStore {
    StateStore::in_dir(dir, Box::new(protector.clone())).unwrap()
}

/// Shared sealed bytes for tests that exercise scheduling across two stores.
#[derive(Debug, Clone, Default)]
pub(super) struct MemorySlot(Arc<std::sync::Mutex<Option<Vec<u8>>>>);

impl RecordSlot for MemorySlot {
    fn read(&self) -> std::io::Result<Option<Vec<u8>>> {
        Ok(self.0.lock().unwrap().clone())
    }

    fn write(&self, bytes: &[u8]) -> std::io::Result<()> {
        *self.0.lock().unwrap() = Some(bytes.to_vec());
        Ok(())
    }
}

struct Rig {
    memory_slot: Option<MemorySlot>,
    _dir: TempDir,
    protector: Shared,
    dir: PathBuf,
    clock: Arc<TestClock>,
    events: Arc<BoundedTamperSink>,
    pki: Pki,
}

impl Rig {
    fn new(tag: &str) -> Self {
        let dir = TempDir::new(tag);
        Self {
            dir: dir.path().to_path_buf(),
            _dir: dir,
            memory_slot: None,
            protector: Shared(Arc::new(MemoryProtector::new().unwrap())),
            clock: TestClock::at(NOW),
            events: Arc::new(BoundedTamperSink::default()),
            pki: pki(),
        }
    }

    fn store(&self) -> StateStore {
        if let Some(slot) = &self.memory_slot {
            return StateStore::new(
                Box::new(slot.clone()),
                Box::new(self.protector.clone()),
                self.dir.join(state::LOCK_FILE),
            );
        }
        store(&self.dir, &self.protector)
    }

    /// A new service run.
    fn guard(&self) -> Guard {
        let g = Guard::new(
            self.store(),
            self.clock.clone(),
            self.events.clone(),
            NOW - DAY,
        );
        g.start().unwrap();
        g
    }

    fn unlock(&self, text: &str, op: Operation) -> Result<Outcome, UnlockError> {
        unlock(
            &self.store(),
            Ok(Some(self.pki.device.clone())),
            &TokenText::new(text).unwrap(),
            op,
            ts(self.clock.now_utc().0),
        )
    }

    fn kinds(&self) -> Vec<TamperEventKind> {
        self.events.drain().into_iter().map(|e| e.kind).collect()
    }
}

fn stop_allowed(g: &Guard) -> bool {
    *g.stop_permission().borrow()
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

fn sample_state() -> State {
    State {
        floor: NOW,
        redeemed: vec![Redeemed {
            nonce: [1; 16],
            expires: NOW + HOUR,
        }],
        session: Some(OpenSession {
            token: Redeemed {
                nonce: [1; 16],
                expires: NOW + HOUR,
            },
            ops: Operation::Stop.bit(),
            max_micros: HOUR,
        }),
        notices: vec![Notice {
            kind: NoticeKind::Replay,
            detail: 0,
            at: NOW,
        }],
    }
}

#[test]
fn the_state_round_trips_and_rejects_anything_else() {
    for state in [State::default(), sample_state()] {
        let bytes = state.encode();
        assert_eq!(State::decode(&bytes).unwrap(), state);
        for cut in 0..bytes.len() {
            assert_eq!(
                State::decode(&bytes[..cut]),
                Err(StateError::Malformed),
                "cut {cut}"
            );
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(State::decode(&trailing), Err(StateError::Malformed));
    }
    let mut v2 = State::default().encode();
    v2[0] = 2;
    assert_eq!(State::decode(&v2), Err(StateError::Malformed));
    // Too many redeemed entries, an unknown session flag, an unknown notice.
    let mut many = State::default().encode();
    many[9..11].copy_from_slice(&u16::try_from(MAX_REDEEMED + 1).unwrap().to_be_bytes());
    assert_eq!(State::decode(&many), Err(StateError::Malformed));
    let mut flag = State::default().encode();
    flag[11] = 2;
    assert_eq!(State::decode(&flag), Err(StateError::Malformed));
    let mut notice = State::default().encode();
    *notice.last_mut().unwrap() = 1;
    notice.extend_from_slice(&[9, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(State::decode(&notice), Err(StateError::Malformed));
    let mut notices = State::default().encode();
    *notices.last_mut().unwrap() = u8::try_from(MAX_NOTICES + 1).unwrap();
    assert_eq!(State::decode(&notices), Err(StateError::Malformed));
    assert!(!StateError::Full.to_string().is_empty());
}

#[test]
fn the_floor_only_rises_and_pruning_follows_the_stored_floor() {
    let mut s = sample_state();
    assert!(!s.raise_floor(NOW - 1));
    assert!(s.raise_floor(NOW + 1));
    assert_eq!(s.floor, NOW + 1);
    s.prune(NOW + HOUR - 1);
    assert!(s.was_redeemed(&[1; 16]));
    s.prune(NOW + HOUR);
    assert!(!s.was_redeemed(&[1; 16]));
    // A full list refuses another redemption.
    let mut full = State::default();
    let session = sample_state().session.unwrap();
    for _ in 0..MAX_REDEEMED {
        full.redeem(session).unwrap();
    }
    assert_eq!(full.redeem(session), Err(StateError::Full));
    // Notices are bounded, keeping the first.
    let mut s = State::default();
    for i in 0..MAX_NOTICES + 3 {
        s.notice(Notice {
            kind: NoticeKind::Rejected,
            detail: 0,
            at: i64::try_from(i).unwrap(),
        });
    }
    assert_eq!(s.notices.len(), MAX_NOTICES);
    assert_eq!(s.notices[0].at, 0);
}

#[test]
fn the_store_is_sealed_and_a_damaged_state_is_an_error_not_a_reset() {
    let rig = Rig::new("store");
    let store = rig.store();
    assert_eq!(store.load().unwrap(), State::default());
    store
        .update(|s| {
            *s = sample_state();
            Ok::<_, std::io::Error>(())
        })
        .unwrap();
    let raw = std::fs::read(rig.dir.join(state::STATE_FILE)).unwrap();
    assert!(!raw.windows(16).any(|w| w == [1; 16]));
    assert_eq!(store.load().unwrap(), sample_state());
    // A change that fails writes nothing.
    let failed: Result<(), std::io::Error> = store.update(|s| {
        s.floor = 0;
        Err(std::io::Error::other("no"))
    });
    assert!(failed.is_err());
    assert_eq!(store.load().unwrap().floor, NOW);
    // Another machine's key, or garbage: an error.
    let other = Shared(Arc::new(MemoryProtector::new().unwrap()));
    assert!(
        super::state::StateStore::in_dir(&rig.dir, Box::new(other))
            .unwrap()
            .load()
            .is_err()
    );
    std::fs::write(rig.dir.join(state::STATE_FILE), b"junk").unwrap();
    assert!(store.load().is_err());
    let blocked: Result<(), std::io::Error> = store.update(|_| Ok(()));
    assert!(blocked.is_err());
}

// ---------------------------------------------------------------------------
// Redeem
// ---------------------------------------------------------------------------

#[test]
fn a_token_is_redeemed_once_and_only_for_its_operations() {
    let p = pki();
    let mut s = State::default();
    let text = p.token(&[Operation::Stop], 1, 4 * HOUR);
    let session = redeem(&mut s, &text, &p.device, ts(NOW), Operation::Stop).unwrap();
    assert_eq!(session.ops, Operation::Stop.bit());
    // Left: 4 h from nbf, one minute gone.
    assert_eq!(session.max_micros, 4 * HOUR - MINUTE);
    assert!(s.was_redeemed(&[1; 16]));
    assert_eq!(s.session, Some(session));
    assert_eq!(
        redeem(&mut s, &text, &p.device, ts(NOW), Operation::Stop),
        Err(RedeemError::Replay)
    );
    let mut fresh = State::default();
    assert_eq!(
        redeem(&mut fresh, &text, &p.device, ts(NOW), Operation::Uninstall),
        Err(RedeemError::NotAllowed(Operation::Uninstall))
    );
    assert_eq!(fresh, State::default());
    assert!(matches!(
        redeem(
            &mut fresh,
            "not a token!",
            &p.device,
            ts(NOW),
            Operation::Stop
        ),
        Err(RedeemError::Malformed(_))
    ));
}

#[test]
fn clock_rollback_cannot_revive_an_expired_token() {
    let p = pki();
    let text = p.token(&[Operation::Stop], 2, HOUR);
    // The floor is past the token's end: setting the clock back does not
    // help.
    let mut s = State {
        floor: NOW + 2 * HOUR,
        ..State::default()
    };
    assert_eq!(
        redeem(&mut s, &text, &p.device, ts(NOW), Operation::Stop),
        Err(RedeemError::Rejected(Rejection::Expired))
    );
    // Expired by the clock itself.
    let mut s = State::default();
    assert_eq!(
        redeem(
            &mut s,
            &text,
            &p.device,
            ts(NOW + 2 * HOUR),
            Operation::Stop
        ),
        Err(RedeemError::Rejected(Rejection::Expired))
    );
}

#[test]
fn a_token_for_another_device_is_refused() {
    let p = pki();
    let text = p.token(&[Operation::Stop], 3, HOUR);
    let other = Device {
        device: HostId(uuid(9)),
        ..p.device.clone()
    };
    assert_eq!(
        redeem(
            &mut State::default(),
            &text,
            &other,
            ts(NOW),
            Operation::Stop
        ),
        Err(RedeemError::Rejected(Rejection::OtherDevice))
    );
}

#[test]
fn a_reusable_diagnostics_token_is_not_recorded() {
    let p = pki();
    let text = p.token_with(&[Operation::Diagnostics], 4, NOW - MINUTE, HOUR, false);
    let mut s = State::default();
    redeem(&mut s, &text, &p.device, ts(NOW), Operation::Diagnostics).unwrap();
    assert!(s.redeemed.is_empty());
    redeem(&mut s, &text, &p.device, ts(NOW), Operation::Diagnostics).unwrap();
    for e in [
        RedeemError::Replay,
        RedeemError::NotAllowed(Operation::Stop),
        RedeemError::State(StateError::Full),
        RedeemError::Rejected(Rejection::Expired),
    ] {
        assert!(!e.to_string().is_empty());
    }
}

// ---------------------------------------------------------------------------
// Guard
// ---------------------------------------------------------------------------

#[test]
fn stop_is_locked_by_default_and_opens_only_for_a_stop_session() {
    let rig = Rig::new("default");
    let g = rig.guard();
    assert!(!stop_allowed(&g));
    // Nothing to take up.
    assert!(!g.claim().unwrap());
    assert!(!stop_allowed(&g));
    // A diagnostics-only session does not open stop.
    rig.unlock(
        &rig.pki
            .token_with(&[Operation::Diagnostics], 5, NOW - MINUTE, HOUR, true),
        Operation::Diagnostics,
    )
    .unwrap();
    assert!(g.claim().unwrap());
    assert!(!stop_allowed(&g));
    assert!(g.allows(Operation::Diagnostics));
    // A stop session does.
    assert_eq!(
        rig.unlock(&rig.pki.token(&[Operation::Stop], 6, HOUR), Operation::Stop)
            .unwrap(),
        Outcome::Unlocked
    );
    assert!(g.claim().unwrap());
    assert!(stop_allowed(&g));
    // The same session is not taken up twice.
    assert!(!g.claim().unwrap());
    let kinds = rig.kinds();
    assert_eq!(
        kinds,
        [
            TamperEventKind::MaintenanceStarted {
                ops: Operation::Diagnostics.bit()
            },
            TamperEventKind::MaintenanceEnded {
                ops: Operation::Diagnostics.bit(),
                reason: EndReason::Replaced
            },
            TamperEventKind::MaintenanceStarted {
                ops: Operation::Stop.bit()
            },
        ]
    );
}

#[test]
fn a_session_ends_on_monotonic_time_not_the_wall_clock() {
    let rig = Rig::new("expiry");
    let g = rig.guard();
    rig.unlock(&rig.pki.token(&[Operation::Stop], 7, HOUR), Operation::Stop)
        .unwrap();
    g.claim().unwrap();
    assert!(stop_allowed(&g));
    // Setting the wall clock back changes nothing.
    rig.clock.set_utc(NOW - 30 * DAY);
    rig.clock.advance(HOUR - MINUTE - 1);
    g.expire().unwrap();
    assert!(stop_allowed(&g));
    rig.clock.advance(1);
    g.expire().unwrap();
    assert!(!stop_allowed(&g));
    assert!(!g.allows(Operation::Stop));
    assert_eq!(rig.store().load().unwrap().session, None);
    assert!(rig.kinds().contains(&TamperEventKind::MaintenanceEnded {
        ops: Operation::Stop.bit(),
        reason: EndReason::Expired
    }));
}

#[test]
fn a_resume_ends_the_session_and_a_restart_never_resumes_it() {
    let rig = Rig::new("restart");
    let g = rig.guard();
    rig.unlock(&rig.pki.token(&[Operation::Stop], 8, HOUR), Operation::Stop)
        .unwrap();
    g.claim().unwrap();
    g.interrupt(EndReason::Resume).unwrap();
    assert!(!stop_allowed(&g));
    // Nothing left to take up, in this run or the next.
    assert!(!g.claim().unwrap());
    let next = rig.guard();
    assert!(!next.claim().unwrap());

    // A crash with a session open: the next start records it as ended.
    rig.unlock(&rig.pki.token(&[Operation::Stop], 9, HOUR), Operation::Stop)
        .unwrap();
    rig.kinds();
    let crashed = rig.guard();
    assert!(!stop_allowed(&crashed));
    assert!(!crashed.claim().unwrap());
    assert_eq!(
        rig.kinds(),
        [TamperEventKind::MaintenanceEnded {
            ops: Operation::Stop.bit(),
            reason: EndReason::Restart
        }]
    );
    // And the token stays redeemed.
    assert!(matches!(
        rig.unlock(&rig.pki.token(&[Operation::Stop], 9, HOUR), Operation::Stop),
        Err(UnlockError::Refused(RedeemError::Replay))
    ));
}

#[test]
fn the_floor_advances_by_counted_time_and_by_anchors_only() {
    let rig = Rig::new("floor");
    let g = rig.guard();
    // The initial floor is the trust set's issue time.
    assert_eq!(rig.store().load().unwrap().floor, NOW - DAY);
    rig.clock.advance(10 * MINUTE);
    g.write_floor().unwrap();
    assert_eq!(rig.store().load().unwrap().floor, NOW - DAY + 10 * MINUTE);
    // A wall-clock jump forward does not raise it.
    rig.clock.set_utc(NOW + 300 * DAY);
    g.write_floor().unwrap();
    assert_eq!(rig.store().load().unwrap().floor, NOW - DAY + 10 * MINUTE);
    // Anchored time does, and counting goes on from there.
    g.anchor(NOW + 10 * MINUTE).unwrap();
    rig.clock.advance(MINUTE);
    g.write_floor().unwrap();
    assert_eq!(rig.store().load().unwrap().floor, NOW + 11 * MINUTE);
    // An older anchor never lowers it.
    g.anchor(NOW).unwrap();
    assert_eq!(rig.store().load().unwrap().floor, NOW + 11 * MINUTE);
}

#[test]
fn a_session_past_the_floor_is_not_taken_up() {
    let rig = Rig::new("stale-session");
    let g = rig.guard();
    rig.unlock(
        &rig.pki.token(&[Operation::Stop], 10, HOUR),
        Operation::Stop,
    )
    .unwrap();
    g.anchor(NOW + 2 * HOUR).unwrap();
    assert!(!g.claim().unwrap());
    assert!(!stop_allowed(&g));
}

// ---------------------------------------------------------------------------
// Command line
// ---------------------------------------------------------------------------

#[test]
fn an_unenrolled_device_needs_no_token() {
    let rig = Rig::new("unenrolled");
    let out = unlock(
        &rig.store(),
        Ok(None),
        &TokenText::new("").unwrap(),
        Operation::Uninstall,
        ts(NOW),
    );
    assert_eq!(out.unwrap(), Outcome::NotProtected);
    // An identity that cannot be read fails closed.
    let out = unlock(
        &rig.store(),
        Err(std::io::Error::other("damaged")),
        &TokenText::new("").unwrap(),
        Operation::Uninstall,
        ts(NOW),
    );
    assert!(matches!(out, Err(UnlockError::Io(_))));
}

#[test]
fn refusals_are_left_for_the_service_to_report() {
    let rig = Rig::new("notices");
    assert!(matches!(
        rig.unlock("", Operation::Uninstall),
        Err(UnlockError::NoToken)
    ));
    let other_device = {
        let mut p = pki();
        p.device.device = HostId(uuid(9));
        p.token(&[Operation::Uninstall], 11, HOUR)
    };
    // Signed by a key this device does not trust, for another device.
    assert!(matches!(
        rig.unlock(&other_device, Operation::Uninstall),
        Err(UnlockError::Refused(RedeemError::Rejected(_)))
    ));
    let ok = rig.pki.token(&[Operation::Uninstall], 12, HOUR);
    rig.unlock(&ok, Operation::Uninstall).unwrap();
    assert!(matches!(
        rig.unlock(&ok, Operation::Uninstall),
        Err(UnlockError::Refused(RedeemError::Replay))
    ));
    let g = rig.guard();
    let kinds = rig.kinds();
    assert_eq!(
        kinds,
        [
            // The uninstall session was opened while no service ran: the
            // start records it as ended, never takes it up.
            TamperEventKind::MaintenanceEnded {
                ops: Operation::Uninstall.bit(),
                reason: EndReason::Restart
            },
            TamperEventKind::UninstallBlocked,
            TamperEventKind::UnlockRejected(None),
            TamperEventKind::UninstallBlocked,
            TamperEventKind::ReplayRejected,
            TamperEventKind::UninstallBlocked,
        ]
    );
    assert!(!g.claim().unwrap());
    for k in kinds {
        assert!(!k.name().is_empty());
    }
    assert!(!UnlockError::NoToken.to_string().is_empty());
}

#[test]
fn an_uninstall_session_offers_stop() {
    let rig = Rig::new("uninstall");
    let g = rig.guard();
    rig.unlock(
        &rig.pki.token(&[Operation::Uninstall], 13, HOUR),
        Operation::Uninstall,
    )
    .unwrap();
    assert!(g.claim().unwrap());
    assert!(stop_allowed(&g));
    assert!(g.allows(Operation::Uninstall));
    assert!(!g.allows(Operation::Stop));
}

#[test]
fn token_text_is_bounded_and_never_printed() {
    assert!(TokenText::new("ABCDE-12345 67890").is_some());
    assert!(TokenText::new("a=b").is_none());
    assert!(TokenText::new(&"A".repeat(unlock_cli::MAX_TOKEN_TEXT + 1)).is_none());
    let t = TokenText::new("SECRET").unwrap();
    assert!(!format!("{t:?}").contains("SECRET"));
}

#[test]
fn the_locked_guard_never_allows_stop() {
    assert!(!*Locked::default().stop_permission().borrow());
}

#[test]
fn a_guard_takes_nothing_up_before_it_starts() {
    let rig = Rig::new("unstarted");
    let g = Guard::new(rig.store(), rig.clock.clone(), rig.events.clone(), 0);
    rig.unlock(
        &rig.pki.token(&[Operation::Stop], 15, HOUR),
        Operation::Stop,
    )
    .unwrap();
    // Before the state is loaded, a session may be a previous run's: fail
    // closed.
    assert!(g.claim().is_err());
    assert!(!stop_allowed(&g));
    // Opened before this run started: ended, never taken up.
    g.start().unwrap();
    assert!(!g.claim().unwrap());
    assert!(!stop_allowed(&g));
    assert_eq!(
        rig.kinds(),
        [TamperEventKind::MaintenanceEnded {
            ops: Operation::Stop.bit(),
            reason: EndReason::Restart
        }]
    );
}

#[test]
fn a_second_start_leaves_this_runs_session_alone() {
    let rig = Rig::new("restart");
    let g = rig.guard();
    rig.unlock(
        &rig.pki.token(&[Operation::Stop], 16, HOUR),
        Operation::Stop,
    )
    .unwrap();
    // Opened after this run started (the service starts the guard before it
    // reports itself running), so this run's to take up.
    g.start().unwrap();
    assert!(g.claim().unwrap());
    assert!(stop_allowed(&g));
    g.start().unwrap();
    assert!(stop_allowed(&g));
    assert!(g.allows(Operation::Stop));
}

/// Waits for the stop permission to become `want`, failing with the
/// subsystem's health and the tamper events if it does not.
async fn wait_permission(
    permission: &mut tokio::sync::watch::Receiver<bool>,
    want: bool,
    sub: &GuardSubsystem,
    rig: &Rig,
) {
    use crate::subsystem::Subsystem as _;
    // Generous: this only bounds a hang. The wait finishes in milliseconds,
    // but an instrumented coverage build on a loaded runner has been seen
    // to take over 5 s for the blocking file work.
    const WAIT: std::time::Duration = std::time::Duration::from_secs(60);
    let waited = tokio::time::timeout(WAIT, permission.wait_for(|a| *a == want)).await;
    assert!(
        matches!(waited, Ok(Ok(_))),
        "the stop permission did not become {want}: health {:?}, events {:?}",
        sub.health(),
        rig.kinds(),
    );
}

/// The subsystem under a supervisor, with its guard started as the service
/// starts it: before the service reports itself running.
fn started_subsystem(
    rig: &Rig,
) -> (
    Arc<Guard>,
    Arc<GuardSubsystem>,
    crate::supervisor::Supervisor,
) {
    use crate::{
        subsystem::Subsystem as _,
        supervisor::{RestartPolicy, Supervisor},
    };
    let guard = Arc::new(Guard::new(
        rig.store(),
        rig.clock.clone(),
        rig.events.clone(),
        0,
    ));
    guard.start().unwrap();
    let sub = Arc::new(GuardSubsystem::new(guard.clone()));
    assert_eq!(sub.name(), GuardSubsystem::NAME);
    let supervisor = Supervisor::new(vec![sub.clone()], RestartPolicy::default()).unwrap();
    (guard, sub, supervisor)
}

// Real time, not paused: the subsystem does its file work on blocking
// threads, and with paused time tokio auto-advances the clock past the
// timeouts while that work is still running on a slow disk. Nothing here
// waits on the subsystem's own intervals, so real time keeps it fast.
#[tokio::test]
async fn the_subsystem_takes_up_and_ends_sessions() {
    use crate::{
        control::{HostEvent, PowerChange},
        subsystem::Subsystem as _,
    };
    let rig = Rig::new("subsystem");
    let (guard, sub, supervisor) = started_subsystem(&rig);
    let events = supervisor.host_events();
    let handle = supervisor.start();
    let mut permission = guard.stop_permission();
    rig.unlock(
        &rig.pki.token(&[Operation::Stop], 14, HOUR),
        Operation::Stop,
    )
    .unwrap();
    events.publish(HostEvent::UnlockRequested);
    wait_permission(&mut permission, true, &sub, &rig).await;
    events.publish(HostEvent::Power(PowerChange::Resume));
    wait_permission(&mut permission, false, &sub, &rig).await;
    assert_eq!(sub.health(), crate::subsystem::Health::Healthy);
    let report = handle.shutdown(std::time::Duration::from_secs(60)).await;
    assert!(report.is_clean(), "{report:?}");
}

// The race the Windows ARM and Linux runners hit: the unlock lands after
// the service reported itself running but before the subsystem first read
// the state, and its signal before the subsystem subscribed. Both orders
// of the subsystem's first state read and the unlock are covered, on both
// runtime flavours.
async fn an_unlock_before_the_subsystem_runs_is_taken_up(tag: &str, yields: usize) {
    use crate::control::HostEvent;
    // Exercise the real lock and sealed-state transactions. Flushing a new
    // file per update can exhaust the stop deadline on a busy test host.
    let rig = Rig {
        memory_slot: Some(MemorySlot::default()),
        ..Rig::new(tag)
    };
    let (guard, sub, supervisor) = started_subsystem(&rig);
    let events = supervisor.host_events();
    let handle = supervisor.start();
    let mut permission = guard.stop_permission();
    for _ in 0..yields {
        tokio::task::yield_now().await;
    }
    rig.unlock(
        &rig.pki.token(&[Operation::Stop], 17, HOUR),
        Operation::Stop,
    )
    .unwrap();
    events.publish(HostEvent::UnlockRequested);
    wait_permission(&mut permission, true, &sub, &rig).await;
    assert_eq!(
        rig.kinds(),
        [TamperEventKind::MaintenanceStarted {
            ops: Operation::Stop.bit()
        }]
    );
    // The blocking claim publishes stop permission before startup reports
    // ready. Keep the early unlock above, then stop the running subsystem.
    let mut state = handle.subscribe();
    let ready = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        state.wait_for(|s| matches!(s, crate::lifecycle::AgentState::Running)),
    )
    .await
    .is_ok_and(|observed| observed.is_ok());
    assert!(
        ready,
        "tamper did not become ready after unlock: {:?}",
        handle.report()
    );
    let report = handle.shutdown(std::time::Duration::from_secs(60)).await;
    assert!(report.is_clean(), "{report:?}");
    assert!(!stop_allowed(&guard));
    assert!(rig.store().load().unwrap().session.is_none());
    assert_eq!(
        rig.kinds(),
        [TamperEventKind::MaintenanceEnded {
            ops: Operation::Stop.bit(),
            reason: EndReason::Restart,
        }]
    );
}

#[tokio::test]
async fn an_unlock_before_the_subsystem_runs_is_taken_up_current_thread() {
    for (n, yields) in [0, 1, 2, 5, 20].into_iter().enumerate() {
        an_unlock_before_the_subsystem_runs_is_taken_up(&format!("early-ct-{n}"), yields).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unlock_before_the_subsystem_runs_is_taken_up_multi_thread() {
    for (n, yields) in [0, 1, 2, 5, 20].into_iter().enumerate() {
        an_unlock_before_the_subsystem_runs_is_taken_up(&format!("early-mt-{n}"), yields).await;
    }
}

#[test]
fn server_revoked_nonces_end_active_session_and_block_offline_redemption() {
    let rig = Rig::new("revoke-nonces");
    let guard = rig.guard();
    let active_tok = rig.pki.token(&[Operation::Stop], 41, HOUR);
    let unused_tok = rig.pki.token(&[Operation::Stop], 42, HOUR);

    rig.unlock(&active_tok, Operation::Stop).unwrap();
    assert!(guard.claim().unwrap());
    assert!(guard.allows(Operation::Stop));

    // Server revokes both the active session's nonce (41) and an unused token (42).
    let applied = guard
        .revoke_nonces(&[[41; 16], [42; 16]], NOW + 31 * DAY)
        .unwrap();
    assert_eq!(applied, vec![[41; 16], [42; 16]]);
    assert!(!guard.allows(Operation::Stop));
    assert!(rig.kinds().contains(&TamperEventKind::MaintenanceEnded {
        ops: Operation::Stop.bit(),
        reason: EndReason::Revoked,
    }));

    // Presenting the unused revoked token offline is now rejected as replay/revoked.
    assert!(rig.unlock(&unused_tok, Operation::Stop).is_err());
}

#[tokio::test]
async fn policy_tamper_updates_watch_triggers_and_debugger_detection_flow_through_subsystem() {
    use crate::subsystem::Subsystem as _;
    use palisade_policy::model::{PolicySettings as BundleSettings, TamperLevel, TamperSettings};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug)]
    struct StubHardening {
        applied: std::sync::Mutex<Vec<TamperLevel>>,
        debugger: bool,
    }
    impl super::process::ProcessHardening for StubHardening {
        fn apply_mitigations(&self, level: TamperLevel) -> super::process::MitigationReport {
            self.applied.lock().unwrap().push(level);
            super::process::MitigationReport {
                applied: vec!["ProcessDynamicCodePolicy"],
                failed: Vec::new(),
            }
        }
        fn check_debugger(&self) -> super::process::DebuggerStatus {
            super::process::DebuggerStatus {
                local: self.debugger,
                remote: false,
            }
        }
    }

    let rig = Rig::new("policy-watch-debug");
    let guard = Arc::new(rig.guard());

    // Clock skew detection against trusted floor.
    rig.clock.set_utc(NOW - 10 * MINUTE);
    assert!(guard.check_clock_skew(300).is_some());
    assert!(
        rig.kinds()
            .iter()
            .any(|k| matches!(k, TamperEventKind::ClockSkew { .. }))
    );
    rig.clock.set_utc(NOW);

    let cfg = Arc::new(crate::host::ConfigSubsystem::new(
        crate::config::LoadedConfig {
            config: crate::config::AgentConfig::default(),
            source: None,
        },
    ));
    let harden_runs = Arc::new(AtomicUsize::new(0));
    let runs_clone = Arc::clone(&harden_runs);
    let hardening = Arc::new(StubHardening {
        applied: std::sync::Mutex::new(Vec::new()),
        debugger: true,
    });
    let (watch_tx, watch_rx) = tokio::sync::mpsc::channel(8);

    let sub = Arc::new(
        GuardSubsystem::new(Arc::clone(&guard))
            .with_hardener(Box::new(move || {
                runs_clone.fetch_add(1, Ordering::SeqCst);
                0
            }))
            .with_process_hardening(
                Arc::clone(&hardening) as Arc<dyn super::process::ProcessHardening>
            )
            .with_watch_triggers(watch_rx)
            .with_config_updates(cfg.subscribe()),
    );
    let (ctx, ctrl) = crate::subsystem::SubsystemContext::for_test();
    let task = tokio::spawn(sub.run(ctx));
    ctrl.wait_ready().await;

    // Wait for startup harden + debugger check.
    for _ in 0..50 {
        if harden_runs.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(harden_runs.load(Ordering::SeqCst) >= 1);
    assert_eq!(
        hardening.applied.lock().unwrap().as_slice(),
        &[TamperLevel::Moderate]
    );

    // Policy update raises tamper level to Strong & config_read_level to 2.
    assert!(cfg.apply_policy(&BundleSettings {
        tamper: Some(TamperSettings {
            level: TamperLevel::Strong,
            config_read_level: 2,
            ..Default::default()
        }),
        ..Default::default()
    }));
    for _ in 0..50 {
        if guard.level() == TamperLevel::Strong {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(guard.level(), TamperLevel::Strong);
    assert_eq!(guard.config_read_level(), 2);

    // Watch trigger runs a debounced verify-and-repair pass immediately.
    let before = harden_runs.load(Ordering::SeqCst);
    watch_tx
        .send(super::checks::WatchTrigger::RegistryKeyChanged(
            r"SOFTWARE\Palisade\Agent".into(),
        ))
        .await
        .unwrap();
    for _ in 0..50 {
        if harden_runs.load(Ordering::SeqCst) > before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(harden_runs.load(Ordering::SeqCst) > before);

    ctrl.stop();
    task.await.unwrap().unwrap();

    let kinds = rig.kinds();
    assert!(
        kinds
            .iter()
            .any(|k| matches!(k, TamperEventKind::DebuggerDetected { remote: false })),
        "{kinds:?}"
    );
    assert!(
        kinds.iter().any(|k| matches!(
            k,
            TamperEventKind::LevelChanged {
                from: TamperLevel::Moderate,
                to: TamperLevel::Strong,
                reboot_required: true,
            }
        )),
        "{kinds:?}"
    );
}
