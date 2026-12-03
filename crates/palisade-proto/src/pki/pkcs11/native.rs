//! Authenticated, read-only session on one configured PKCS#11 token.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::eddsa::{EddsaParams, EddsaSignatureScheme};
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{
    Attribute, AttributeType, KeyType as TokenKeyType, ObjectClass, ObjectHandle,
};
use cryptoki::session::{Session, UserType};
use cryptoki::types::RawAuthPin;

use super::{
    KeyError, KeyType, Pkcs11Error, Pkcs11KeyHandle, Pkcs11Mechanism, Pkcs11Provider, PublicKey,
    crypto,
};

fn module_error(error: cryptoki::error::Error) -> Pkcs11Error {
    Pkcs11Error::Module(error.to_string())
}

// A module (or its crypto library) can install thread-local destructors that
// run after C_Finalize. Unloading it earlier leaves dangling callbacks on macOS.
// Keep one library reference per trusted path. Sessions and logins still close.
fn load_module(path: &Path) -> Result<Pkcs11, Pkcs11Error> {
    static MODULES: Mutex<BTreeMap<PathBuf, Pkcs11>> = Mutex::new(BTreeMap::new());
    let path = path
        .canonicalize()
        .map_err(|e| Pkcs11Error::Module(e.to_string()))?;
    let mut modules = MODULES
        .lock()
        .map_err(|_| Pkcs11Error::Module("PKCS#11 module lock poisoned".into()))?;
    match modules.entry(path) {
        Entry::Occupied(entry) => Ok(entry.get().clone()),
        Entry::Vacant(entry) => {
            let library = Pkcs11::new(entry.key()).map_err(module_error)?;
            Ok(entry.insert(library).clone())
        }
    }
}

// Only constructed after successful C_Initialize, including on later login failures.
struct InitializedModule(Pkcs11);

impl Drop for InitializedModule {
    fn drop(&mut self) {
        let _ = self.0.clone().finalize();
    }
}

/// Owns one module initialization and serializes use of its authenticated session.
/// Register multiple keys on the same token through a single provider.
pub struct CryptokiProvider {
    session: Mutex<Session>,
    // Fields drop in declaration order: close the session before C_Finalize.
    _module: InitializedModule,
    slot_id: u64,
    token_label: String,
    combined_sha384: bool,
}

impl CryptokiProvider {
    /// Loads a trusted native module and logs in to the specified slot and token.
    /// The PIN is consumed only during login. The session cannot modify token objects.
    ///
    /// # Errors
    ///
    /// Returns an error if the module is already initialized, the selected token
    /// is absent, or initialization, session setup or authentication fails.
    pub fn open(
        module: &Path,
        slot_id: u64,
        token_label: &str,
        pin: &[u8],
    ) -> Result<Self, Pkcs11Error> {
        if !module.is_absolute() {
            return Err(Pkcs11Error::Module("expected absolute module path".into()));
        }
        let context = load_module(module)?;
        context
            .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .map_err(module_error)?;
        let module = InitializedModule(context);
        let slot = module
            .0
            .get_slots_with_token()
            .map_err(module_error)?
            .into_iter()
            .find(|s| s.id() == slot_id)
            .ok_or(Pkcs11Error::SlotNotFound(slot_id))?;
        if module.0.get_token_info(slot).map_err(module_error)?.label() != token_label {
            return Err(Pkcs11Error::SlotNotFound(slot_id));
        }
        let combined_sha384 = module
            .0
            .get_mechanism_list(slot)
            .map_err(module_error)?
            .contains(&MechanismType::ECDSA_SHA384);
        let session = module.0.open_ro_session(slot).map_err(module_error)?;
        let pin = RawAuthPin::new(Box::new(pin.to_vec()));
        session
            .login_with_raw(UserType::User, &pin)
            .map_err(|_| Pkcs11Error::AuthFailed)?;
        Ok(Self {
            session: Mutex::new(session),
            _module: module,
            slot_id,
            token_label: token_label.into(),
            combined_sha384,
        })
    }

    fn session(&self, handle: &Pkcs11KeyHandle) -> Result<MutexGuard<'_, Session>, Pkcs11Error> {
        if handle.slot_id != self.slot_id || handle.token_label != self.token_label {
            return Err(Pkcs11Error::SlotNotFound(handle.slot_id));
        }
        self.session
            .lock()
            .map_err(|_| Pkcs11Error::Module("PKCS#11 session lock poisoned".into()))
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
        let session = self.session(handle)?;
        let key = object(&session, handle, ObjectClass::PUBLIC_KEY)?;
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
    }

    fn sign(
        &self,
        handle: &Pkcs11KeyHandle,
        mechanism: Pkcs11Mechanism,
        message: &[u8],
    ) -> Result<Vec<u8>, Pkcs11Error> {
        let session = self.session(handle)?;
        let key = object(&session, handle, ObjectClass::PRIVATE_KEY)?;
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
    }
}
