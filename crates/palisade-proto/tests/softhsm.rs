//! Disposable token qualification. Run with scripts/test-softhsm.sh.
#![cfg(all(feature = "pkcs11", feature = "issuance"))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::PathBuf;
use std::str::FromStr;

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::Attribute;
use cryptoki::session::{Session, UserType};
use cryptoki::types::AuthPin;
use palisade_proto::events::Timestamp;
use palisade_proto::pki::issue::CaCertificate;
use palisade_proto::pki::{
    CryptokiProvider, Domain, KeyPurpose, Pkcs11Error, Pkcs11KeyHandle, Pkcs11Signer,
    SignatureAlgorithm, Signer, Validity,
};

fn generate(session: &Session, public: &str, private: &str, id: u8, edwards: bool) {
    let (mechanism, params) = if edwards {
        (
            Mechanism::EccEdwardsKeyPairGen,
            b"\x13\x0cedwards25519".as_slice(),
        )
    } else {
        (
            Mechanism::EccKeyPairGen,
            b"\x06\x05\x2b\x81\x04\x00\x22".as_slice(),
        )
    };
    session
        .generate_key_pair(
            &mechanism,
            &[
                Attribute::Token(true),
                Attribute::Verify(true),
                Attribute::EcParams(params.into()),
                Attribute::Label(public.as_bytes().into()),
                Attribute::Id(vec![id]),
            ],
            &[
                Attribute::Token(true),
                Attribute::Sign(true),
                Attribute::Private(true),
                Attribute::Sensitive(true),
                Attribute::Extractable(false),
                Attribute::Label(private.as_bytes().into()),
                Attribute::Id(vec![id]),
            ],
        )
        .unwrap();
}

#[test]
#[ignore = "requires a fresh isolated SoftHSM store from scripts/test-softhsm.sh"]
fn disposable_token() {
    let dir = PathBuf::from(std::env::var_os("PALISADE_SOFTHSM_DIR").unwrap());
    let module = PathBuf::from(std::env::var_os("PALISADE_SOFTHSM_MODULE").unwrap());
    let config = dir.join("softhsm2.conf");
    assert_eq!(
        Some(config.clone().into_os_string()),
        std::env::var_os("SOFTHSM2_CONF")
    );
    assert_eq!(
        fs::read_to_string(config).unwrap(),
        format!("directories.tokendir = {}\n", dir.join("tokens").display())
    );
    assert_eq!(fs::read_dir(dir.join("tokens")).unwrap().count(), 0);
    let pin = fs::read_to_string(dir.join("pin")).unwrap();
    let pin = pin.trim_end();
    let label = "palisade-disposable";
    let context = Pkcs11::new(&module).unwrap();
    context
        .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        .unwrap();
    let slots = context.get_slots_with_token().unwrap();
    let [empty] = slots.as_slice() else {
        panic!("expected one empty SoftHSM slot")
    };
    assert!(!context.get_token_info(*empty).unwrap().token_initialized());
    let so = AuthPin::new(
        fs::read_to_string(dir.join("so-pin"))
            .unwrap()
            .trim_end()
            .into(),
    );
    context.init_token(*empty, &so, label).unwrap();
    // SoftHSM reassigns CK_SLOT_ID after initialization (including on reload).
    context.clone().finalize().unwrap();
    context
        .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        .unwrap();
    let slots = context.get_slots_with_initialized_token().unwrap();
    let [slot] = slots.as_slice() else {
        panic!("expected one initialized test token")
    };
    let slot_id = slot.id();
    let session = context.open_rw_session(*slot).unwrap();
    session.login(UserType::So, Some(&so)).unwrap();
    session.init_pin(&AuthPin::new(pin.into())).unwrap();
    session.logout().unwrap();
    session
        .login(UserType::User, Some(&AuthPin::new(pin.into())))
        .unwrap();
    generate(&session, "root", "root", 1, false);
    generate(&session, "unlock", "unlock", 2, true);
    generate(&session, "crossed", "other-private", 3, false);
    generate(&session, "other-public", "crossed", 3, false);
    generate(&session, "root", "root", 4, false);
    drop(session);
    context.clone().finalize().unwrap();

    assert!(matches!(
        CryptokiProvider::open(&module, slot_id, label, b"invalid"),
        Err(Pkcs11Error::AuthFailed)
    ));
    assert!(matches!(
        CryptokiProvider::open(&module, slot_id, "other token", pin.as_bytes()),
        Err(Pkcs11Error::SlotNotFound(_))
    ));
    assert!(matches!(
        CryptokiProvider::open(&module, u64::MAX, label, pin.as_bytes()),
        Err(Pkcs11Error::SlotNotFound(_))
    ));
    drop(context);
    assert!(matches!(
        CryptokiProvider::open(&dir.join("missing-module"), slot_id, label, pin.as_bytes()),
        Err(Pkcs11Error::Module(_))
    ));
    let provider = CryptokiProvider::open(&module, slot_id, label, pin.as_bytes()).unwrap();
    let mut signer = Pkcs11Signer::new(provider);
    let handle = |name: &str, id| Pkcs11KeyHandle::new(slot_id, label, name, id);
    let alg = SignatureAlgorithm::EcdsaP384Sha384;
    assert!(matches!(
        signer.register(handle("root", vec![99]), KeyPurpose::RootCa, alg),
        Err(Pkcs11Error::ObjectNotFound(_))
    ));
    assert!(matches!(
        signer.register(handle("root", vec![]), KeyPurpose::RootCa, alg),
        Err(Pkcs11Error::Module(_))
    ));
    assert!(matches!(
        signer.register(handle("unlock", vec![2]), KeyPurpose::RootCa, alg),
        Err(Pkcs11Error::Key(_))
    ));
    let root = signer
        .register(handle("root", vec![1]), KeyPurpose::RootCa, alg)
        .unwrap();
    let unlock = signer
        .register(
            handle("unlock", vec![2]),
            KeyPurpose::UnlockToken,
            SignatureAlgorithm::Ed25519,
        )
        .unwrap();
    for (kid, domain) in [(root, Domain::TrustSet), (unlock, Domain::Unlock)] {
        let sig = signer.sign(&kid, domain, b"qualification").unwrap();
        let key = signer.public_key(&kid).unwrap();
        assert!(key.verify(sig.algorithm(), domain, b"qualification", sig.bytes()));
        assert!(!key.verify(sig.algorithm(), domain, b"modified", sig.bytes()));
    }
    assert!(signer.sign(&unlock, Domain::TrustSet, b"x").is_err());
    let crossed = signer
        .register(handle("crossed", vec![3]), KeyPurpose::RootCa, alg)
        .unwrap();
    assert!(signer.sign(&crossed, Domain::TrustSet, b"x").is_err());
    assert!(signer.sign_x509(&crossed, &[0x30, 0]).is_err());
    let validity = Validity::new(
        Timestamp::from_str("2026-01-01T00:00:00.000000Z").unwrap(),
        Timestamp::from_str("2036-01-01T00:00:00.000000Z").unwrap(),
    )
    .unwrap();
    let ca = CaCertificate::self_signed_root(&signer, &root, "Test Root", validity).unwrap();
    fs::write(dir.join("root.der"), ca.der()).unwrap();
    let subject = signer
        .register(handle("root", vec![4]), KeyPurpose::IssuingCa, alg)
        .unwrap();
    fs::write(
        dir.join("subject.der"),
        signer.public_key(&subject).unwrap().spki_der(),
    )
    .unwrap();
    fs::write(dir.join("slot"), slot_id.to_string()).unwrap();
}
