//! Fuzzes the break-glass unlock token decoders and the agent's offline
//! verification (#222): the input is a token in its binary form, and again
//! as text, which an operator types or pastes on the device. No input may
//! panic. Every input that decodes must re-encode to exactly the same bytes,
//! because the format has one encoding per value. A trust set whose unlock
//! key never signed anything must refuse every input.
#![no_main]

use libfuzzer_sys::fuzz_target;
use palisade_proto::events::{HostId, TenantId, Timestamp};
use palisade_proto::pki::daily_code::{DailyCode, UtcDay};
use palisade_proto::pki::secret_code::SecretCodeHash;
use palisade_proto::pki::unlock::UnlockToken;
use palisade_proto::pki::{
    KeyPurpose, KeyStatus, SignatureAlgorithm, Signer, SkewTolerance, SoftwareSigner, TrustSet,
    TrustedKey, Validity,
};
use std::sync::OnceLock;

fn now() -> Timestamp {
    Timestamp::from_unix_micros(1_795_000_000_000_000).unwrap()
}

fn trust() -> &'static TrustSet {
    static TRUST: OnceLock<TrustSet> = OnceLock::new();
    TRUST.get_or_init(|| {
        let mut signer = SoftwareSigner::new();
        let p384 = SignatureAlgorithm::EcdsaP384Sha384;
        let ed = SignatureAlgorithm::Ed25519;
        let root = signer.generate(KeyPurpose::RootCa, p384).unwrap();
        let unlock = signer.generate(KeyPurpose::UnlockToken, ed).unwrap();
        let window = Validity::new(Timestamp::MIN, Timestamp::MAX).unwrap();
        let listed = |kid, alg| {
            TrustedKey::new(
                signer.public_key(&kid).unwrap(),
                signer.purpose(&kid).unwrap(),
                alg,
                KeyStatus::Active,
                window,
            )
            .unwrap()
        };
        let mut set = TrustSet::new(1, now(), &[p384, ed]).unwrap();
        set.add_trust_key(listed(root, p384)).unwrap();
        set.add_unlock_key(listed(unlock, ed)).unwrap();
        set
    })
}

fn check(token: &UnlockToken) {
    let c = token.claims();
    assert!(
        token
            .verify(trust(), c.device, c.tenant, now(), SkewTolerance::DEFAULT)
            .is_err()
    );
    let _ = token.verify(
        trust(),
        HostId(c.issuer),
        TenantId(c.issuer),
        now(),
        SkewTolerance::DEFAULT,
    );
}

fuzz_target!(|data: &[u8]| {
    if let Ok(token) = UnlockToken::decode(data) {
        assert_eq!(token.encode(), data);
        assert_eq!(UnlockToken::from_text(&token.to_text()).unwrap(), token);
        check(&token);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(token) = UnlockToken::from_text(text) {
            check(&token);
        }
        if let Ok(code) = DailyCode::parse(text) {
            assert_eq!(DailyCode::parse(&code.to_text()), Ok(code));
        }
        if let Ok(day) = UtcDay::parse_iso(text) {
            assert_eq!(UtcDay::parse_iso(&day.format_iso()), Ok(day));
        }
        if let Ok(hash) = SecretCodeHash::parse(text) {
            assert_eq!(SecretCodeHash::parse(&hash.to_encoded()), Ok(hash));
        }
    }
});
