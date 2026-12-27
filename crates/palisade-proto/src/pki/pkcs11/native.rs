//! Authenticated, read-only session on one configured PKCS#11 token.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::eddsa::{EddsaParams, EddsaSignatureScheme};
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{
    Attribute, AttributeType, KeyType as TokenKeyType, ObjectClass, ObjectHandle,
};
use cryptoki::session::{Session, UserType};
use cryptoki::types::RawAuthPin;
use zeroize::{Zeroize as _, Zeroizing};

use super::{
    KeyError, KeyType, Pkcs11Error, Pkcs11KeyHandle, Pkcs11Mechanism, Pkcs11Provider, PublicKey,
    crypto,
};

fn module_error(error: cryptoki::error::Error) -> Pkcs11Error {
    Pkcs11Error::Module(error.to_string())
}

struct SlotLogin {
    refs: usize,
    mac: crypto::MacKey,
    pin_tag: [u8; 32],
}

impl Drop for SlotLogin {
    fn drop(&mut self) {
        self.pin_tag.zeroize();
    }
}

struct ModuleState {
    library: Pkcs11,
    init_refs: usize,
    slot_logins: BTreeMap<u64, SlotLogin>,
}

fn acquire_init<E>(
    init_refs: &mut usize,
    initialize: impl FnOnce() -> Result<(), E>,
    on_overflow: impl FnOnce() -> E,
) -> Result<(), E> {
    let next = init_refs.checked_add(1).ok_or_else(on_overflow)?;
    if *init_refs == 0 {
        initialize()?;
    }
    *init_refs = next;
    Ok(())
}

fn release_init(
    init_refs: &mut usize,
    slot_logins: &mut BTreeMap<u64, SlotLogin>,
    finalize: impl FnOnce(),
) {
    if *init_refs == 0 {
        return;
    }
    *init_refs -= 1;
    if *init_refs == 0 {
        slot_logins.clear();
        finalize();
    }
}

fn acquire_slot_login(
    slot_logins: &mut BTreeMap<u64, SlotLogin>,
    slot_id: u64,
    pin: &[u8],
    login: impl FnOnce() -> Result<(), Pkcs11Error>,
) -> Result<(), Pkcs11Error> {
    match slot_logins.entry(slot_id) {
        Entry::Occupied(mut entry) => {
            let existing = entry.get_mut();
            if !existing.mac.verify(pin, &existing.pin_tag) {
                return Err(Pkcs11Error::AuthFailed);
            }
            existing.refs = existing.refs.checked_add(1).ok_or_else(|| {
                Pkcs11Error::Module("PKCS#11 slot login refcount overflow".into())
            })?;
            Ok(())
        }
        Entry::Vacant(entry) => {
            // Generate the MAC key before calling C_Login so an RNG failure cannot
            // leave the token logged in without a tracked SlotLogin entry.
            let mut key = Zeroizing::new([0u8; 32]);
            crypto::random(&mut *key).map_err(|e| Pkcs11Error::Module(e.0.into()))?;
            let mac = crypto::MacKey::new(&key);
            let pin_tag = mac.tag(pin);
            login()?;
            entry.insert(SlotLogin {
                refs: 1,
                mac,
                pin_tag,
            });
            Ok(())
        }
    }
}

fn release_slot_login(
    slot_logins: &mut BTreeMap<u64, SlotLogin>,
    slot_id: u64,
    logout: impl FnOnce(),
) {
    let should_logout = match slot_logins.entry(slot_id) {
        Entry::Occupied(mut entry) => {
            let slot = entry.get_mut();
            if slot.refs <= 1 {
                entry.remove();
                true
            } else {
                slot.refs -= 1;
                false
            }
        }
        Entry::Vacant(_) => false,
    };
    if should_logout {
        logout();
    }
}

// A module (or its crypto library) can install thread-local destructors that
// run after C_Finalize. Unloading it earlier leaves dangling callbacks on macOS.
// Keep one library reference per trusted path and serialize C_Initialize,
// C_Finalize, and per-slot login/logout under a per-module mutex.
fn load_module(path: &Path) -> Result<Arc<Mutex<ModuleState>>, Pkcs11Error> {
    static MODULES: Mutex<BTreeMap<PathBuf, Arc<Mutex<ModuleState>>>> = Mutex::new(BTreeMap::new());
    let path = path
        .canonicalize()
        .map_err(|e| Pkcs11Error::Module(e.to_string()))?;
    let mut modules = MODULES
        .lock()
        .map_err(|_| Pkcs11Error::Module("PKCS#11 module lock poisoned".into()))?;
    match modules.entry(path) {
        Entry::Occupied(entry) => Ok(Arc::clone(entry.get())),
        Entry::Vacant(entry) => {
            let library = Pkcs11::new(entry.key()).map_err(module_error)?;
            let state = Arc::new(Mutex::new(ModuleState {
                library,
                init_refs: 0,
                slot_logins: BTreeMap::new(),
            }));
            Ok(Arc::clone(entry.insert(state)))
        }
    }
}

// Only constructed after incrementing init_refs (and calling C_Initialize on 0 -> 1).
struct InitializedModule {
    state: Arc<Mutex<ModuleState>>,
}

impl InitializedModule {
    fn acquire(state: Arc<Mutex<ModuleState>>) -> Result<(Self, Pkcs11), Pkcs11Error> {
        let library = {
            let mut guard = state
                .lock()
                .map_err(|_| Pkcs11Error::Module("PKCS#11 module state lock poisoned".into()))?;
            let lib = guard.library.clone();
            acquire_init(
                &mut guard.init_refs,
                || {
                    lib.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
                        .map_err(module_error)
                },
                || Pkcs11Error::Module("PKCS#11 init refcount overflow".into()),
            )?;
            lib
        };
        Ok((Self { state }, library))
    }
}

impl Drop for InitializedModule {
    fn drop(&mut self) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        let lib = guard.library.clone();
        let state = &mut *guard;
        release_init(&mut state.init_refs, &mut state.slot_logins, || {
            let _ = lib.finalize();
        });
    }
}

// Owns one authenticated session and refcounts the process-wide slot login.
// Always dropped before InitializedModule so C_Logout and C_CloseSession
// complete before C_Finalize can run.
struct SlotSession {
    session: Mutex<Option<Session>>,
    module: Arc<Mutex<ModuleState>>,
    slot_id: u64,
}

impl SlotSession {
    fn login(
        session: Session,
        module: Arc<Mutex<ModuleState>>,
        slot_id: u64,
        pin: &[u8],
    ) -> Result<Self, Pkcs11Error> {
        {
            let mut guard = module
                .lock()
                .map_err(|_| Pkcs11Error::Module("PKCS#11 module state lock poisoned".into()))?;
            acquire_slot_login(&mut guard.slot_logins, slot_id, pin, || {
                let pin = RawAuthPin::new(Box::new(pin.to_vec()));
                session
                    .login_with_raw(UserType::User, &pin)
                    .map_err(|_| Pkcs11Error::AuthFailed)
            })?;
        }
        Ok(Self {
            session: Mutex::new(Some(session)),
            module,
            slot_id,
        })
    }
}

impl Drop for SlotSession {
    fn drop(&mut self) {
        let Ok(mut guard) = self.module.lock() else {
            return;
        };
        let session = self.session.lock().ok().and_then(|mut g| g.take());
        release_slot_login(&mut guard.slot_logins, self.slot_id, || {
            if let Some(ref session) = session {
                let _ = session.logout();
            }
        });
        drop(session);
    }
}

/// Owns one module initialization reference and serializes use of its authenticated session.
pub struct CryptokiProvider {
    // Fields drop in declaration order: logout and close the session before C_Finalize.
    session: SlotSession,
    _module: InitializedModule,
    slot_id: u64,
    token_label: String,
    combined_sha384: bool,
}

impl CryptokiProvider {
    /// Loads a trusted native module and logs in to the specified slot and token.
    pub fn open(
        module: &Path,
        slot_id: u64,
        token_label: &str,
        pin: &[u8],
    ) -> Result<Self, Pkcs11Error> {
        if !module.is_absolute() {
            return Err(Pkcs11Error::Module("expected absolute module path".into()));
        }
        let state = load_module(module)?;
        let (initialized, library) = InitializedModule::acquire(Arc::clone(&state))?;
        let slot = library
            .get_slots_with_token()
            .map_err(module_error)?
            .into_iter()
            .find(|s| s.id() == slot_id)
            .ok_or(Pkcs11Error::SlotNotFound(slot_id))?;
        if library.get_token_info(slot).map_err(module_error)?.label() != token_label {
            return Err(Pkcs11Error::SlotNotFound(slot_id));
        }
        let combined_sha384 = library
            .get_mechanism_list(slot)
            .map_err(module_error)?
            .contains(&MechanismType::ECDSA_SHA384);
        let session = library.open_ro_session(slot).map_err(module_error)?;
        let session = SlotSession::login(session, state, slot_id, pin)?;
        Ok(Self {
            session,
            _module: initialized,
            slot_id,
            token_label: token_label.into(),
            combined_sha384,
        })
    }

    fn with_session<T>(
        &self,
        handle: &Pkcs11KeyHandle,
        f: impl FnOnce(&Session) -> Result<T, Pkcs11Error>,
    ) -> Result<T, Pkcs11Error> {
        if handle.slot_id != self.slot_id || handle.token_label != self.token_label {
            return Err(Pkcs11Error::SlotNotFound(handle.slot_id));
        }
        let guard = self
            .session
            .session
            .lock()
            .map_err(|_| Pkcs11Error::Module("PKCS#11 session lock poisoned".into()))?;
        let session = guard
            .as_ref()
            .ok_or_else(|| Pkcs11Error::Module("PKCS#11 session closed".into()))?;
        f(session)
    }
}

fn object(
    session: &Session,
    handle: &Pkcs11KeyHandle,
    class: ObjectClass,
) -> Result<ObjectHandle, Pkcs11Error> {
    let mut template = vec![
        Attribute::Token(true),
        Attribute::Class(class),
        Attribute::Label(handle.object_label.as_bytes().to_vec()),
    ];
    if !handle.cka_id.is_empty() {
        template.push(Attribute::Id(handle.cka_id.clone()));
    }
    match session
        .find_objects(&template)
        .map_err(module_error)?
        .as_slice()
    {
        [key] => Ok(*key),
        [] => Err(Pkcs11Error::ObjectNotFound(handle.object_label.clone())),
        _ => Err(Pkcs11Error::Module("ambiguous token key selector".into())),
    }
}

impl Pkcs11Provider for CryptokiProvider {
    fn public_key(&self, handle: &Pkcs11KeyHandle) -> Result<PublicKey, Pkcs11Error> {
        self.with_session(handle, |session| {
            let key = object(session, handle, ObjectClass::PUBLIC_KEY)?;
            let attrs = session
                .get_attributes(
                    key,
                    &[
                        AttributeType::KeyType,
                        AttributeType::EcParams,
                        AttributeType::EcPoint,
                    ],
                )
                .map_err(module_error)?;
            let unsupported = Pkcs11Error::Key(KeyError::UnsupportedPublicKey);
            let [
                Attribute::KeyType(kind),
                Attribute::EcParams(params),
                Attribute::EcPoint(point),
            ] = attrs.as_slice()
            else {
                return Err(unsupported);
            };
            // Named-curve OIDs, plus the PKCS#11 Edwards curveName used by SoftHSM.
            // CKA_EC_POINT is a DER OCTET STRING for Weierstrass keys. Edwards
            // modules return either the raw public value or an OCTET STRING.
            let (key_type, raw) = match (*kind, params.as_slice()) {
                (TokenKeyType::EC, b"\x06\x05\x2b\x81\x04\x00\x22") => (
                    KeyType::P384,
                    point.strip_prefix(&[0x04, 97]).ok_or(unsupported)?,
                ),
                (TokenKeyType::EC_EDWARDS, b"\x06\x03\x2b\x65\x70" | b"\x13\x0cedwards25519") => {
                    let raw = if point.len() == 32 {
                        point
                    } else {
                        point.strip_prefix(&[0x04, 32]).ok_or(unsupported)?
                    };
                    (KeyType::Ed25519, raw)
                }
                _ => return Err(unsupported),
            };
            PublicKey::from_raw(key_type, raw).map_err(Pkcs11Error::Key)
        })
    }

    fn sign(
        &self,
        handle: &Pkcs11KeyHandle,
        mechanism: Pkcs11Mechanism,
        message: &[u8],
    ) -> Result<Vec<u8>, Pkcs11Error> {
        self.with_session(handle, |session| {
            let key = object(session, handle, ObjectClass::PRIVATE_KEY)?;
            let digest;
            let (mechanism, input) = match mechanism {
                Pkcs11Mechanism::EcdsaSha384 if self.combined_sha384 => {
                    (Mechanism::EcdsaSha384, message)
                }
                Pkcs11Mechanism::EcdsaSha384 => {
                    digest = crypto::sha384(message);
                    (Mechanism::Ecdsa, digest.as_slice())
                }
                Pkcs11Mechanism::Eddsa => (
                    Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure)),
                    message,
                ),
            };
            session.sign(&mechanism, key, input).map_err(module_error)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_refcount_initializes_on_zero_to_one_and_finalizes_on_one_to_zero() {
        let mut init_refs = 0usize;
        let mut slot_logins = BTreeMap::new();
        let mut events = Vec::new();

        // Failed 0 -> 1 leaves refcount at 0.
        let err = acquire_init(
            &mut init_refs,
            || {
                events.push("init_fail");
                Err("boom")
            },
            || "overflow",
        );
        assert_eq!(err, Err("boom"));
        assert_eq!(init_refs, 0);

        // First acquire initializes; second increments without re-initializing.
        acquire_init(
            &mut init_refs,
            || {
                events.push("init");
                Ok::<(), &str>(())
            },
            || "overflow",
        )
        .unwrap();
        acquire_init(
            &mut init_refs,
            || {
                events.push("init_unexpected");
                Ok::<(), &str>(())
            },
            || "overflow",
        )
        .unwrap();
        assert_eq!(init_refs, 2);
        assert_eq!(events, vec!["init_fail", "init"]);

        // First release does not finalize; second release finalizes.
        release_init(&mut init_refs, &mut slot_logins, || {
            events.push("finalize_early")
        });
        assert_eq!(init_refs, 1);
        release_init(&mut init_refs, &mut slot_logins, || events.push("finalize"));
        assert_eq!(init_refs, 0);
        assert_eq!(events, vec!["init_fail", "init", "finalize"]);

        // Re-acquiring after finalize initializes cleanly again.
        acquire_init(
            &mut init_refs,
            || {
                events.push("reinit");
                Ok::<(), &str>(())
            },
            || "overflow",
        )
        .unwrap();
        assert_eq!(init_refs, 1);
        assert_eq!(events, vec!["init_fail", "init", "finalize", "reinit"]);
    }

    #[test]
    fn slot_login_refcount_verifies_pin_and_logs_out_only_on_last_session() {
        let mut slot_logins = BTreeMap::new();
        let mut events = Vec::new();

        // Failed initial login does not insert a slot entry.
        let err = acquire_slot_login(&mut slot_logins, 1, b"wrong", || {
            events.push("login_1_fail");
            Err(Pkcs11Error::AuthFailed)
        });
        assert!(matches!(err, Err(Pkcs11Error::AuthFailed)));
        assert!(!slot_logins.contains_key(&1));

        // Slot 1 opens with valid PIN.
        acquire_slot_login(&mut slot_logins, 1, b"pin-1", || {
            events.push("login_1");
            Ok(())
        })
        .unwrap();
        assert_eq!(slot_logins.get(&1).map(|s| s.refs), Some(1));

        // Mismatched PIN on an active slot MUST fail with AuthFailed without altering refs.
        let mismatch = acquire_slot_login(&mut slot_logins, 1, b"wrong-pin", || {
            events.push("login_1_mismatch_unexpected");
            Ok(())
        });
        assert!(matches!(mismatch, Err(Pkcs11Error::AuthFailed)));
        assert_eq!(slot_logins.get(&1).map(|s| s.refs), Some(1));

        // Matching PIN on an active slot succeeds and increments refs without re-running C_Login.
        acquire_slot_login(&mut slot_logins, 1, b"pin-1", || {
            events.push("login_1_dup");
            Ok(())
        })
        .unwrap();
        assert_eq!(slot_logins.get(&1).map(|s| s.refs), Some(2));

        // Slot 2 opens independently with its own PIN.
        acquire_slot_login(&mut slot_logins, 2, b"pin-2", || {
            events.push("login_2");
            Ok(())
        })
        .unwrap();
        assert_eq!(slot_logins.get(&2).map(|s| s.refs), Some(1));

        // Closing one session on slot 1 does not log out.
        release_slot_login(&mut slot_logins, 1, || events.push("logout_1_early"));
        assert_eq!(slot_logins.get(&1).map(|s| s.refs), Some(1));

        // Closing the only session on slot 2 logs out slot 2.
        release_slot_login(&mut slot_logins, 2, || events.push("logout_2"));
        assert!(!slot_logins.contains_key(&2));

        // Closing the final session on slot 1 logs out slot 1.
        release_slot_login(&mut slot_logins, 1, || events.push("logout_1"));
        assert!(slot_logins.is_empty());

        // After logout, a new session on slot 1 can log in with a rotated PIN.
        acquire_slot_login(&mut slot_logins, 1, b"pin-1-rotated", || {
            events.push("login_1_rotated");
            Ok(())
        })
        .unwrap();
        assert_eq!(slot_logins.get(&1).map(|s| s.refs), Some(1));
        assert!(matches!(
            acquire_slot_login(&mut slot_logins, 1, b"pin-1", || Ok(())),
            Err(Pkcs11Error::AuthFailed)
        ));

        assert_eq!(
            events,
            vec![
                "login_1_fail",
                "login_1",
                "login_2",
                "logout_2",
                "logout_1",
                "login_1_rotated"
            ]
        );
    }

    #[test]
    fn concurrent_module_and_slot_lifecycle_is_serialized() {
        #[derive(Default)]
        struct MockState {
            init_refs: usize,
            slot_logins: BTreeMap<u64, SlotLogin>,
            initialized: bool,
            logged_in_slots: BTreeMap<u64, bool>,
        }

        let state = Arc::new(Mutex::new(MockState::default()));
        let mut threads = Vec::new();
        for tid in 0..8u64 {
            let state = Arc::clone(&state);
            threads.push(std::thread::spawn(move || {
                let slot_id = tid % 2;
                let pin: &[u8] = if slot_id == 0 { b"pin-0" } else { b"pin-1" };
                for _ in 0..50 {
                    {
                        let mut g = state.lock().unwrap();
                        let was_init = g.initialized;
                        acquire_init(
                            &mut g.init_refs,
                            || {
                                assert!(!was_init, "double C_Initialize");
                                Ok::<(), ()>(())
                            },
                            || (),
                        )
                        .unwrap();
                        g.initialized = true;
                    }
                    {
                        let mut g = state.lock().unwrap();
                        assert!(g.initialized, "login without active init");
                        let was_logged_in =
                            g.logged_in_slots.get(&slot_id).copied().unwrap_or(false);
                        acquire_slot_login(&mut g.slot_logins, slot_id, pin, || {
                            assert!(!was_logged_in, "double C_Login on slot");
                            Ok(())
                        })
                        .unwrap();
                        g.logged_in_slots.insert(slot_id, true);
                        // Wrong PIN while slot is active must be rejected without altering refs.
                        let refs_before = g.slot_logins.get(&slot_id).map(|s| s.refs);
                        assert!(matches!(
                            acquire_slot_login(&mut g.slot_logins, slot_id, b"wrong", || Ok(())),
                            Err(Pkcs11Error::AuthFailed)
                        ));
                        assert_eq!(g.slot_logins.get(&slot_id).map(|s| s.refs), refs_before);
                    }
                    {
                        let mut g = state.lock().unwrap();
                        let mut logged_out = false;
                        release_slot_login(&mut g.slot_logins, slot_id, || {
                            logged_out = true;
                        });
                        if logged_out {
                            assert!(
                                g.logged_in_slots.remove(&slot_id).unwrap_or(false),
                                "logout without login"
                            );
                        }
                    }
                    {
                        let mut g = state.lock().unwrap();
                        let mut finalized = false;
                        let s = &mut *g;
                        release_init(&mut s.init_refs, &mut s.slot_logins, || {
                            finalized = true;
                        });
                        if finalized {
                            assert!(s.initialized, "double C_Finalize");
                            assert!(
                                s.logged_in_slots.is_empty(),
                                "C_Finalize while slots still logged in"
                            );
                            s.initialized = false;
                        }
                    }
                }
            }));
        }
        for handle in threads {
            handle.join().unwrap();
        }
        let g = state.lock().unwrap();
        assert_eq!(g.init_refs, 0);
        assert!(!g.initialized);
        assert!(g.slot_logins.is_empty());
        assert!(g.logged_in_slots.is_empty());
    }
}
