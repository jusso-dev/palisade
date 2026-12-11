#![allow(clippy::indexing_slicing)]

use std::str::FromStr;
use std::sync::OnceLock;
use std::time::Duration;

use proptest::prelude::*;

use super::crypto::{self, PrivateKey, Rng};
use super::trust_set::{MAX_KEYS, MAX_PINS, MAX_SIGNATURES, MAX_VERSION_STEP};
use super::*;
use crate::events::{Sha256Hex, Timestamp};

const P384: SignatureAlgorithm = SignatureAlgorithm::EcdsaP384Sha384;
const ED: SignatureAlgorithm = SignatureAlgorithm::Ed25519;
const SECOND: i64 = 1_000_000;
const MINUTE: i64 = 60 * SECOND;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 86_400 * SECOND;

fn ts(s: &str) -> Timestamp {
    Timestamp::from_str(s).unwrap()
}

fn now() -> Timestamp {
    ts("2026-11-24T00:00:00.000000Z")
}

fn plus(t: Timestamp, micros: i64) -> Timestamp {
    Timestamp::from_unix_micros(t.unix_micros() + micros).unwrap()
}

fn year() -> Validity {
    Validity::new(plus(now(), -180 * DAY), plus(now(), 180 * DAY)).unwrap()
}

fn window(days: i64) -> Validity {
    Validity::new(now(), plus(now(), days * DAY)).unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn find(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
        .unwrap()
}

fn micros_of(d: Duration) -> i64 {
    i64::try_from(d.as_micros()).unwrap()
}

fn with_extra_signature(envelope: &[u8], extra: Signature) -> Vec<u8> {
    let signed = SignedTrustSet::decode(envelope).unwrap();
    let mut sigs = signed.signatures().to_vec();
    sigs.push(extra);
    SignedTrustSet::from_parts(signed.payload().to_vec(), sigs)
        .unwrap()
        .encode()
}

fn flip_sig(signed: &SignedTrustSet, kid: Kid, idx: usize, mask: u8) -> Vec<u8> {
    let mut sigs = signed.signatures().to_vec();
    let i = sigs.iter().position(|s| s.kid() == kid).unwrap();
    let mut bytes = sigs[i].bytes().to_vec();
    bytes[idx] ^= mask;
    sigs[i] = Signature::new(kid, sigs[i].algorithm(), bytes).unwrap();
    SignedTrustSet::from_parts(signed.payload().to_vec(), sigs)
        .unwrap()
        .encode()
}

struct Fixture {
    signer: SoftwareSigner,
    root: Kid,
    t1: Kid,
    t2: Kid,
    policy: Kid,
    unlock: Kid,
}

impl Fixture {
    fn new() -> Self {
        let mut signer = SoftwareSigner::new();
        let root = signer.generate(KeyPurpose::RootCa, P384).unwrap();
        let t1 = signer.generate(KeyPurpose::TrustSet, P384).unwrap();
        let t2 = signer.generate(KeyPurpose::TrustSet, P384).unwrap();
        let policy = signer.generate(KeyPurpose::PolicySigning, P384).unwrap();
        let unlock = signer.generate(KeyPurpose::UnlockToken, ED).unwrap();
        Self {
            signer,
            root,
            t1,
            t2,
            policy,
            unlock,
        }
    }

    fn public(&self, kid: Kid) -> PublicKey {
        self.signer.public_key(&kid).unwrap()
    }

    fn listed(&self, kid: Kid, validity: Validity) -> TrustedKey {
        let purpose = self.signer.purpose(&kid).unwrap();
        let public = self.public(kid);
        let alg = match public.key_type() {
            KeyType::P384 => P384,
            KeyType::Ed25519 => ED,
        };
        TrustedKey::new(public, purpose, alg, KeyStatus::Active, validity).unwrap()
    }

    fn set(&self, version: u64, issued_at: Timestamp, trust: &[Kid]) -> TrustSet {
        let mut set = TrustSet::new(version, issued_at, &[P384, ED]).unwrap();
        for kid in trust {
            set.add_trust_key(self.listed(*kid, year())).unwrap();
        }
        set.add_policy_key(self.listed(self.policy, year()))
            .unwrap();
        set.add_unlock_key(self.listed(self.unlock, year()))
            .unwrap();
        set.add_server_pin(Sha256Hex::from_bytes([7; 32])).unwrap();
        set
    }

    fn sign(&self, set: &TrustSet, kids: &[Kid]) -> Vec<u8> {
        SignedTrustSet::sign(set, &self.signer, kids)
            .unwrap()
            .encode()
    }

    fn anchor(&self) -> TrustAnchor {
        TrustAnchor::new(self.public(self.root), SkewTolerance::DEFAULT).unwrap()
    }

    fn anchor_at_v1(&self) -> TrustAnchor {
        let mut anchor = self.anchor();
        anchor
            .accept(
                &self.sign(&self.set(1, now(), &[self.t1]), &[self.root]),
                now(),
            )
            .unwrap();
        anchor
    }

    fn anchor_with_trust_keys(
        &self,
        issued_at: Timestamp,
        entries: &[(Kid, Validity)],
    ) -> TrustAnchor {
        let mut v1 = TrustSet::new(1, issued_at, &[P384]).unwrap();
        for &(kid, validity) in entries {
            v1.add_trust_key(self.listed(kid, validity)).unwrap();
        }
        TrustAnchor::with_current(self.public(self.root), v1, SkewTolerance::DEFAULT).unwrap()
    }
}

// ---------------------------------------------------------------------------
// Known-answer vectors from OpenSSL
// ---------------------------------------------------------------------------

const KAT_P384_SPKI: &str = "3076301006072a8648ce3d020106052b8104002203620004de495437b1bac58c26f5a3fb80bcebb2194848f88f3fc10bac9a05d3a8827a1cbf18920cafa4d80d3ade4bcaed58096176621003288dd13007138fe8c399fad1068f72d3a7c0c29a3a86c217122572ff3c1f73a793449e77f141d5133c9fdcc9";
const KAT_P384_SPKI_SHA256: &str =
    "9415f6e9651246eca130fb05c0f9c108c74d6aefebe5e18f7cef6b1a9a127d0e";
const KAT_P384_SIG: &str = "0ec2bed45b9d40521ee71c5c803da2cc386c55969d2eb72d71dba040b10d99ea3cef1334217caaf7b6a871e58276e16d644b90c12108f96a9198fe31b7e514559e889f2769f11d0d5fdc1c173491dd1d43c69bfafb765c031635e6123b3aebec";
const KAT_ED25519_SPKI: &str =
    "302a300506032b65700321003d3d20bac4e3ccb22f5e1f5f114f6aca1771b4477d344d166a93bcf7e5468e46";
const KAT_ED25519_SPKI_SHA256: &str =
    "68cc65613934a9185ab3fd67b46d2709abf3fcb681ae680478120966f8d828cf";
const KAT_ED25519_SIG: &str = "366d4e94aec8c20727f0d3ca9d748b410a8c71775c263139342e21afeef4affb9190f3a5aada7fa713f4820d4b7dc82af625df68deb8c725c3c882a1564c0308";
const KAT_PAYLOAD: &[u8] = b"known answer payload";

#[test]
fn kid_is_the_first_16_bytes_of_the_spki_sha256() {
    for (spki, digest) in [
        (KAT_P384_SPKI, KAT_P384_SPKI_SHA256),
        (KAT_ED25519_SPKI, KAT_ED25519_SPKI_SHA256),
    ] {
        let der = hex(spki);
        let key = PublicKey::from_spki_der(&der).unwrap();
        assert_eq!(key.spki_sha256().to_string(), digest);
        assert_eq!(key.kid().to_string(), &digest[..32]);
        assert_eq!(Kid::of_spki(&der), key.kid());
        assert_eq!(spki_sha256(&der).to_string(), digest);
    }
}

#[test]
fn independent_signatures_verify_and_only_in_their_domain() {
    for (spki, alg, sig) in [
        (KAT_P384_SPKI, P384, KAT_P384_SIG),
        (KAT_ED25519_SPKI, ED, KAT_ED25519_SIG),
    ] {
        let key = PublicKey::from_spki_der(&hex(spki)).unwrap();
        let sig = hex(sig);
        assert!(key.verify(alg, Domain::TrustSet, KAT_PAYLOAD, &sig));
        assert!(!key.verify(alg, Domain::Policy, KAT_PAYLOAD, &sig));
        assert!(!key.verify(alg, Domain::Unlock, KAT_PAYLOAD, &sig));
        assert!(!key.verify(alg, Domain::TrustSet, b"other payload", &sig));
        let mut flipped = sig.clone();
        flipped[10] ^= 1;
        assert!(!key.verify(alg, Domain::TrustSet, KAT_PAYLOAD, &flipped));
        assert!(!key.verify(alg, Domain::TrustSet, KAT_PAYLOAD, &sig[1..]));
    }
    let p384 = PublicKey::from_spki_der(&hex(KAT_P384_SPKI)).unwrap();
    assert!(!p384.verify(ED, Domain::TrustSet, KAT_PAYLOAD, &hex(KAT_ED25519_SIG)));
}

#[test]
fn domain_prefixes_are_distinct_and_nul_terminated() {
    for domain in Domain::ALL {
        let prefix = domain.prefix();
        assert_eq!(prefix.last(), Some(&0));
        assert_eq!(&prefix[..prefix.len() - 1], domain.label().as_bytes());
        for other in Domain::ALL {
            if other != domain {
                assert!(!other.prefix().starts_with(prefix));
            }
        }
    }
    for (domain, purpose, ok) in [
        (Domain::TrustSet, KeyPurpose::RootCa, true),
        (Domain::TrustSet, KeyPurpose::TrustSet, true),
        (Domain::TrustSet, KeyPurpose::PolicySigning, false),
        (Domain::Policy, KeyPurpose::PolicySigning, true),
        (Domain::Policy, KeyPurpose::RootCa, false),
        (Domain::Policy, KeyPurpose::UpdateSigning, false),
        (Domain::Command, KeyPurpose::PolicySigning, true),
        (Domain::Command, KeyPurpose::RootCa, false),
        (Domain::Command, KeyPurpose::UnlockToken, false),
        (Domain::Unlock, KeyPurpose::UnlockToken, true),
        (Domain::Unlock, KeyPurpose::TrustSet, false),
        (Domain::Update, KeyPurpose::UpdateSigning, true),
        (Domain::Update, KeyPurpose::PolicySigning, false),
    ] {
        assert_eq!(domain.signed_by(purpose), ok, "{domain:?} / {purpose}");
    }
    for &p in KeyPurpose::ALL {
        assert!(!Domain::Enrol.signed_by(p), "{p}");
        assert_eq!(
            Domain::Baseline.signed_by(p),
            p == KeyPurpose::ContentSigning
        );
        assert!(!Domain::OfflineScan.signed_by(p), "{p}");
        assert_eq!(
            Domain::Catalogue.signed_by(p),
            p == KeyPurpose::ContentSigning
        );
        assert_eq!(
            Domain::Attestation.signed_by(p),
            p == KeyPurpose::ContentSigning
        );
        assert_eq!(
            Domain::EvidencePack.signed_by(p),
            p == KeyPurpose::ContentSigning
        );
    }
}

#[test]
fn no_signer_key_or_trust_set_key_serves_the_enrolment_domain() {
    let mut signer = SoftwareSigner::new();
    let root = signer.generate(KeyPurpose::RootCa, P384).unwrap();
    assert_eq!(
        signer.sign(&root, Domain::Enrol, b"x"),
        Err(SignerError::WrongPurpose {
            purpose: KeyPurpose::RootCa,
            domain: Domain::Enrol
        })
    );
    let set = TrustSet::new(1, now(), &[P384]).unwrap();
    let sig = Signature::new(root, P384, vec![0; 96]).unwrap();
    assert_eq!(
        set.verify(Domain::Enrol, b"x", &sig, now(), SkewTolerance::DEFAULT),
        Err(VerifyError::UnknownKey(root))
    );
}

// ---------------------------------------------------------------------------
// Key inventory
// ---------------------------------------------------------------------------

#[test]
fn kid_text_form_is_strict() {
    let valid = "9415f6e9651246eca130fb05c0f9c108";
    assert_eq!(Kid::from_str(valid).unwrap().to_string(), valid);
    for bad in [
        "",
        "9415F6E9651246ECA130FB05C0F9C108",
        "9415f6e9651246eca130fb05c0f9c10",
        "9415f6e9651246eca130fb05c0f9c1080",
        "9415f6e9651246eca130fb05c0f9c10g",
    ] {
        assert_eq!(Kid::from_str(bad), Err(KeyError::InvalidKid), "{bad}");
    }
}

#[test]
fn public_key_encodings_are_strict() {
    let (p384, ed) = (hex(KAT_P384_SPKI), hex(KAT_ED25519_SPKI));
    assert_eq!(
        PublicKey::from_spki_der(&p384).unwrap().key_type(),
        KeyType::P384
    );
    assert_eq!(
        PublicKey::from_spki_der(&ed).unwrap().key_type(),
        KeyType::Ed25519
    );

    let (mut compressed, mut extra, mut other_curve) = (p384.clone(), p384.clone(), p384.clone());
    compressed[23] = 0x02;
    extra.push(0);
    other_curve[19] = 0x23;
    for bad in [
        Vec::new(),
        p384[..p384.len() - 1].to_vec(),
        compressed,
        extra,
        other_curve,
        ed[..ed.len() - 1].to_vec(),
    ] {
        assert_eq!(
            PublicKey::from_spki_der(&bad),
            Err(KeyError::UnsupportedPublicKey)
        );
    }
}

#[test]
fn labels_and_codes_round_trip_and_are_unique() {
    fn check<T: Copy + PartialEq + std::fmt::Debug + std::fmt::Display + FromStr>(
        all: &[T],
        code: fn(T) -> u8,
        from_code: fn(u8) -> Option<T>,
    ) where
        T::Err: std::fmt::Debug,
    {
        let mut codes: Vec<u8> = all.iter().map(|v| code(*v)).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), all.len());
        assert!(!codes.contains(&0));
        for v in all {
            assert_eq!(from_code(code(*v)), Some(*v));
            assert_eq!(T::from_str(&v.to_string()).ok(), Some(*v));
        }
        assert!(T::from_str("nope").is_err());
    }
    check(KeyPurpose::ALL, KeyPurpose::code, KeyPurpose::from_code);
    check(
        KeyAlgorithm::ALL,
        KeyAlgorithm::code,
        KeyAlgorithm::from_code,
    );
    check(
        SignatureAlgorithm::ALL,
        SignatureAlgorithm::code,
        SignatureAlgorithm::from_code,
    );
    check(KeyBackend::ALL, KeyBackend::code, KeyBackend::from_code);
    check(KeyStatus::ALL, KeyStatus::code, KeyStatus::from_code);
    assert_eq!(
        KeyPurpose::ALL
            .iter()
            .map(|p| p.label())
            .collect::<Vec<_>>(),
        [
            "root-ca",
            "issuing-ca",
            "server-tls",
            "trust-set",
            "policy-signing",
            "update-signing",
            "unlock-token",
            "escrow",
            "audit-chain",
            "content-signing"
        ]
    );
}

#[test]
fn every_status_transition_matches_the_table() {
    use KeyStatus::{Active, Compromised, Pending, Retired, Retiring};
    let legal = [
        (Pending, Active),
        (Pending, Retired),
        (Pending, Compromised),
        (Active, Retiring),
        (Active, Compromised),
        (Retiring, Retired),
        (Retiring, Active),
        (Retiring, Compromised),
        (Retired, Compromised),
    ];
    for &from in KeyStatus::ALL {
        for &to in KeyStatus::ALL {
            assert_eq!(
                from.can_become(to),
                legal.contains(&(from, to)),
                "{from} -> {to}"
            );
        }
        assert_eq!(from.signs(), from == Active);
        assert_eq!(from.verifies(), matches!(from, Active | Retiring));
    }
}

#[test]
fn purposes_allow_only_their_algorithms() {
    use KeyAlgorithm::{EcdhP384, EcdsaP384Sha384, Ed25519};
    for &purpose in KeyPurpose::ALL {
        let allowed: Vec<_> = KeyAlgorithm::ALL
            .iter()
            .copied()
            .filter(|a| purpose.allows(*a))
            .collect();
        let expected: &[KeyAlgorithm] = match purpose {
            KeyPurpose::PolicySigning | KeyPurpose::UnlockToken => &[EcdsaP384Sha384, Ed25519],
            KeyPurpose::Escrow => &[EcdhP384],
            _ => &[EcdsaP384Sha384],
        };
        assert_eq!(allowed, expected, "{purpose}");
    }
}

#[test]
fn key_record_lifecycle() {
    let key = PublicKey::from_spki_der(&hex(KAT_P384_SPKI)).unwrap();
    let ed = PublicKey::from_spki_der(&hex(KAT_ED25519_SPKI)).unwrap();
    let (validity, created) = (year(), plus(now(), -DAY));

    assert_eq!(
        KeyRecord::new(
            ed.clone(),
            KeyPurpose::RootCa,
            KeyAlgorithm::Ed25519,
            created,
            validity,
            KeyBackend::File
        ),
        Err(KeyError::AlgorithmNotAllowed {
            purpose: KeyPurpose::RootCa,
            algorithm: KeyAlgorithm::Ed25519
        })
    );
    assert_eq!(
        KeyRecord::new(
            ed,
            KeyPurpose::PolicySigning,
            KeyAlgorithm::EcdsaP384Sha384,
            created,
            validity,
            KeyBackend::File
        ),
        Err(KeyError::KeyTypeMismatch)
    );

    let mut record = KeyRecord::new(
        key.clone(),
        KeyPurpose::PolicySigning,
        KeyAlgorithm::EcdsaP384Sha384,
        created,
        validity,
        KeyBackend::Pkcs11,
    )
    .unwrap();
    assert_eq!(
        (
            record.kid(),
            record.status(),
            record.backend(),
            record.created_at()
        ),
        (key.kid(), KeyStatus::Pending, KeyBackend::Pkcs11, created)
    );
    assert!(!record.can_sign(now()));

    record.transition(KeyStatus::Active).unwrap();
    assert!(record.can_sign(now()));
    assert!(!record.can_sign(plus(validity.not_after(), 1)));
    assert!(!record.can_sign(plus(validity.not_before(), -1)));

    record.transition(KeyStatus::Retiring).unwrap();
    assert!(!record.can_sign(now()));

    let mut escrow = KeyRecord::new(
        key,
        KeyPurpose::Escrow,
        KeyAlgorithm::EcdhP384,
        created,
        validity,
        KeyBackend::Kms,
    )
    .unwrap();
    escrow.transition(KeyStatus::Active).unwrap();
    assert!(!escrow.can_sign(now()));
    assert_eq!(KeyAlgorithm::EcdhP384.signature(), None);
    assert_eq!(KeyAlgorithm::EcdsaP384Sha384.signature(), Some(P384));
    assert_eq!(KeyAlgorithm::Ed25519.signature(), Some(ED));

    record.transition(KeyStatus::Retired).unwrap();
    assert_eq!(
        record.transition(KeyStatus::Active),
        Err(KeyError::IllegalTransition {
            from: KeyStatus::Retired,
            to: KeyStatus::Active
        })
    );
    assert_eq!(record.status(), KeyStatus::Retired);
    record.transition(KeyStatus::Compromised).unwrap();
    for &to in KeyStatus::ALL {
        assert!(record.transition(to).is_err());
    }
}

#[test]
fn certificate_binding_needs_serial_and_key() {
    let (enrolled, other) = (hex(KAT_P384_SPKI), hex(KAT_ED25519_SPKI));
    let binding = CertificateBinding::new(&[0x01, 0x02], &enrolled).unwrap();
    assert!(binding.matches(&[0x01, 0x02], &enrolled));
    assert!(!binding.matches(&[0x01, 0x02], &other));
    assert!(!binding.matches(&[0x01, 0x03], &enrolled));
    assert_eq!(binding.spki_sha256().to_string(), KAT_P384_SPKI_SHA256);
    assert_eq!(
        CertificateBinding::new(&[], &enrolled),
        Err(KeyError::InvalidSerial)
    );
    assert_eq!(
        CertificateBinding::new(&[1; 21], &enrolled),
        Err(KeyError::InvalidSerial)
    );
    assert!(CertificateBinding::new(&[1; 20], &enrolled).is_ok());
}

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------

#[test]
fn validity_skew_edges() {
    let window = Validity::new(now(), plus(now(), DAY)).unwrap();
    let (skew, five, end) = (SkewTolerance::DEFAULT, 5 * MINUTE, window.not_after());
    assert_eq!(window.check(now(), SkewTolerance::ZERO), Ok(()));
    assert_eq!(window.check(end, SkewTolerance::ZERO), Ok(()));
    assert_eq!(window.check(plus(now(), -five), skew), Ok(()));
    assert_eq!(
        window.check(plus(now(), -five - 1), skew),
        Err(TimeError::NotYetValid { not_before: now() })
    );
    assert_eq!(window.check(plus(end, five), skew), Ok(()));
    assert_eq!(
        window.check(plus(end, five + 1), skew),
        Err(TimeError::Expired { not_after: end })
    );
    assert!(window.check(plus(now(), -1), SkewTolerance::ZERO).is_err());
    assert!(window.check(plus(end, 1), SkewTolerance::ZERO).is_err());
    assert!(!window.contains(plus(end, 1)));
    assert!(Validity::new(now(), now()).unwrap().contains(now()));
    let all = Validity::new(Timestamp::MIN, Timestamp::MAX).unwrap();
    assert_eq!(all.check(Timestamp::MIN, SkewTolerance::MAX), Ok(()));
    assert_eq!(all.check(Timestamp::MAX, SkewTolerance::MAX), Ok(()));
    assert!(
        Validity::new(Timestamp::MIN, Timestamp::MIN)
            .unwrap()
            .check(Timestamp::MAX, SkewTolerance::MAX)
            .is_err()
    );
}

#[test]
fn validity_and_skew_constructors() {
    assert_eq!(
        Validity::new(plus(now(), 1), now()),
        Err(TimeError::EmptyWindow)
    );
    assert_eq!(SkewTolerance::default(), SkewTolerance::DEFAULT);
    assert_eq!(SkewTolerance::DEFAULT.as_micros(), 300 * SECOND);
    assert_eq!(
        SkewTolerance::new(Duration::from_secs(3600)),
        Ok(SkewTolerance::MAX)
    );
    assert_eq!(
        SkewTolerance::new(Duration::from_micros(3_600_000_001)),
        Err(TimeError::SkewTooLarge)
    );
    assert_eq!(
        SkewTolerance::new(Duration::MAX),
        Err(TimeError::SkewTooLarge)
    );
    assert_eq!(SkewTolerance::new(Duration::ZERO), Ok(SkewTolerance::ZERO));
}

#[test]
fn clocks() {
    assert_eq!(FixedClock(now()).now(), now());
    assert!(SystemClock.now() > ts("2026-01-01T00:00:00.000000Z"));
}

// ---------------------------------------------------------------------------
// Signer
// ---------------------------------------------------------------------------

#[test]
fn software_signer_signs_and_verifies_both_algorithms() {
    let f = Fixture::new();
    for (kid, domain, alg, len) in [
        (f.policy, Domain::Policy, P384, 96),
        (f.unlock, Domain::Unlock, ED, 64),
    ] {
        let sig = f.signer.sign(&kid, domain, b"payload").unwrap();
        assert_eq!(
            (sig.kid(), sig.algorithm(), sig.bytes().len()),
            (kid, alg, len)
        );
        let public = f.public(kid);
        assert!(public.verify(alg, domain, b"payload", sig.bytes()));
        assert!(!public.verify(alg, domain, b"payloaD", sig.bytes()));
        assert!(!public.verify(alg, Domain::TrustSet, b"payload", sig.bytes()));
        let again = f.signer.sign(&kid, domain, b"payload").unwrap();
        assert!(public.verify(alg, domain, b"payload", again.bytes()));
    }
}

#[test]
fn signer_refuses_cross_purpose_signing() {
    let f = Fixture::new();
    for (kid, purpose, domain) in [
        (f.policy, KeyPurpose::PolicySigning, Domain::TrustSet),
        (f.unlock, KeyPurpose::UnlockToken, Domain::TrustSet),
        (f.root, KeyPurpose::RootCa, Domain::Policy),
        (f.t1, KeyPurpose::TrustSet, Domain::Unlock),
    ] {
        assert_eq!(
            f.signer.sign(&kid, domain, b"x"),
            Err(SignerError::WrongPurpose { purpose, domain })
        );
    }
    let unknown = Kid::from_bytes([0; 16]);
    assert_eq!(
        f.signer.sign(&unknown, Domain::TrustSet, b"x"),
        Err(SignerError::UnknownKey(unknown))
    );
    assert!(f.signer.public_key(&unknown).is_none());
    assert_eq!(
        SignedTrustSet::sign(&f.set(1, now(), &[f.t1]), &f.signer, &[f.policy]),
        Err(TrustSetError::Signer(SignerError::WrongPurpose {
            purpose: KeyPurpose::PolicySigning,
            domain: Domain::TrustSet
        }))
    );
}

#[test]
fn signer_generation_respects_purpose_algorithms() {
    let mut signer = SoftwareSigner::default();
    assert_eq!(
        signer.generate(KeyPurpose::RootCa, ED),
        Err(SignerError::Key(KeyError::AlgorithmNotAllowed {
            purpose: KeyPurpose::RootCa,
            algorithm: KeyAlgorithm::Ed25519
        }))
    );
    assert!(signer.generate(KeyPurpose::Escrow, P384).is_err());
    assert_eq!(signer.kids().count(), 0);
}

#[test]
fn pkcs8_import() {
    for &alg in SignatureAlgorithm::ALL {
        let der = crypto::test_pkcs8(alg);
        let mut signer = SoftwareSigner::new();
        let kid = signer
            .import_pkcs8(KeyPurpose::PolicySigning, alg, &der)
            .unwrap();
        let private = PrivateKey::from_pkcs8(alg, &der, &Rng::new()).unwrap();
        let public =
            PublicKey::from_raw(alg.key_algorithm().key_type(), private.raw_public_key()).unwrap();
        assert_eq!(kid, public.kid());
        let sig = signer.sign(&kid, Domain::Policy, b"p").unwrap();
        assert!(public.verify(alg, Domain::Policy, b"p", sig.bytes()));
        assert_eq!(
            signer.import_pkcs8(KeyPurpose::PolicySigning, alg, &der),
            Err(SignerError::DuplicateKey(kid))
        );
        assert_eq!(signer.kids().collect::<Vec<_>>(), [kid]);
    }
    let mut signer = SoftwareSigner::new();
    let (ed, p384) = (crypto::test_pkcs8(ED), crypto::test_pkcs8(P384));
    for (alg, der) in [
        (P384, ed.as_slice()),
        (ED, p384.as_slice()),
        (P384, &p384[..p384.len() - 1]),
        (ED, &[][..]),
    ] {
        assert_eq!(
            signer.import_pkcs8(KeyPurpose::PolicySigning, alg, der),
            Err(SignerError::BadKeyEncoding)
        );
    }
}

#[test]
fn debug_output_never_contains_key_material() {
    let der = crypto::test_pkcs8(ED);
    let mut signer = SoftwareSigner::new();
    let kid = signer
        .import_pkcs8(KeyPurpose::UnlockToken, ED, &der)
        .unwrap();
    let text = format!("{signer:?}");
    assert!(text.contains(&kid.to_string()));
    let hex_der: String = der.iter().map(|b| format!("{b:02x}")).collect();
    for window in hex_der.as_bytes().chunks(16) {
        assert!(!text.contains(std::str::from_utf8(window).unwrap()));
    }
    let private = PrivateKey::from_pkcs8(ED, &der, &Rng::new()).unwrap();
    assert_eq!(format!("{private:?}"), "PrivateKey(..)");
}

#[test]
fn signature_length_is_checked() {
    let kid = Kid::from_bytes([1; 16]);
    assert_eq!(
        Signature::new(kid, ED, vec![0; 63]),
        Err(SignerError::BadSignatureLength)
    );
    assert_eq!(
        Signature::new(kid, P384, vec![0; 64]),
        Err(SignerError::BadSignatureLength)
    );
    assert!(Signature::new(kid, P384, vec![0; 96]).is_ok());
}

// ---------------------------------------------------------------------------
// Trust-set construction and encoding
// ---------------------------------------------------------------------------

#[test]
fn trust_set_round_trips_canonically() {
    let f = Fixture::new();
    let mut set = f.set(42, now(), &[f.t1, f.t2]);
    set.set_update_root(UpdateRootPointer {
        version: 9,
        sha256: Sha256Hex::from_bytes([3; 32]),
    });
    let bytes = set.encode().unwrap();
    let decoded = TrustSet::decode(&bytes).unwrap();
    assert_eq!(decoded, set);
    assert_eq!(decoded.encode().unwrap(), bytes);
    assert_eq!(
        (
            decoded.trust_version(),
            decoded.issued_at(),
            decoded.update_root().unwrap().version
        ),
        (42, now(), 9)
    );
    assert_eq!(
        (
            decoded.trust_keys().count(),
            decoded.policy_keys().count(),
            decoded.unlock_keys().count(),
            decoded.server_pins().count()
        ),
        (2, 1, 1, 1)
    );
    assert_eq!(decoded.algorithms().collect::<Vec<_>>(), [P384, ED]);

    let signed = SignedTrustSet::sign(&set, &f.signer, &[f.t2, f.root, f.t1]).unwrap();
    let envelope = signed.encode();
    let again = SignedTrustSet::decode(&envelope).unwrap();
    assert_eq!(again, signed);
    assert_eq!(again.encode(), envelope);
    assert_eq!(again.payload(), bytes.as_slice());
    let kids: Vec<Kid> = again.signatures().iter().map(Signature::kid).collect();
    let mut sorted = kids.clone();
    sorted.sort();
    assert_eq!(kids, sorted);
    assert_eq!(
        SignedTrustSet::from_parts(bytes, again.signatures().to_vec()).unwrap(),
        again
    );
}

#[test]
fn trust_set_construction_rules() {
    let f = Fixture::new();
    assert_eq!(
        TrustSet::new(0, now(), &[P384]),
        Err(TrustSetError::ZeroVersion)
    );
    assert_eq!(
        TrustSet::new(1, now(), &[]),
        Err(TrustSetError::NoAlgorithms)
    );
    let mut set = TrustSet::new(1, now(), &[P384]).unwrap();
    assert_eq!(set.encode(), Err(TrustSetError::NoTrustKeys));

    assert_eq!(
        set.add_trust_key(f.listed(f.policy, year())),
        Err(TrustSetError::WrongList {
            list: "trust keys",
            purpose: KeyPurpose::PolicySigning
        })
    );
    assert!(set.add_policy_key(f.listed(f.t1, year())).is_err());
    assert!(set.add_unlock_key(f.listed(f.policy, year())).is_err());
    assert_eq!(
        set.add_unlock_key(f.listed(f.unlock, year())),
        Err(TrustSetError::AlgorithmNotListed(ED))
    );

    set.add_trust_key(f.listed(f.t1, year())).unwrap();
    assert_eq!(
        set.add_trust_key(f.listed(f.t1, year())),
        Err(TrustSetError::DuplicateKey(f.t1))
    );
    let pin = Sha256Hex::from_bytes([1; 32]);
    set.add_server_pin(pin).unwrap();
    assert_eq!(
        set.add_server_pin(pin),
        Err(TrustSetError::DuplicatePin(pin))
    );
    assert!(set.encode().is_ok());

    for status in [
        KeyStatus::Pending,
        KeyStatus::Retired,
        KeyStatus::Compromised,
    ] {
        assert_eq!(
            TrustedKey::new(f.public(f.t2), KeyPurpose::TrustSet, P384, status, year()),
            Err(TrustSetError::StatusNotTrusted(status))
        );
    }
    assert!(
        TrustedKey::new(
            f.public(f.t2),
            KeyPurpose::TrustSet,
            ED,
            KeyStatus::Active,
            year()
        )
        .is_err()
    );
    assert!(
        TrustedKey::new(
            f.public(f.unlock),
            KeyPurpose::UnlockToken,
            P384,
            KeyStatus::Active,
            year()
        )
        .is_err()
    );

    assert_eq!(
        SignedTrustSet::sign(&set, &f.signer, &[]),
        Err(TrustSetError::SignatureCount)
    );
    assert_eq!(
        SignedTrustSet::sign(&set, &f.signer, &[f.root, f.root]),
        Err(TrustSetError::DuplicateKey(f.root))
    );
    assert_eq!(
        SignedTrustSet::sign(&set, &f.signer, &[f.root; MAX_SIGNATURES + 1]),
        Err(TrustSetError::SignatureCount)
    );
}

#[test]
fn list_limits() {
    let mut set = TrustSet::new(1, now(), &[P384]).unwrap();
    for i in 0..MAX_PINS {
        let mut pin = [0u8; 32];
        pin[0] = u8::try_from(i).unwrap();
        set.add_server_pin(Sha256Hex::from_bytes(pin)).unwrap();
    }
    assert_eq!(
        set.add_server_pin(Sha256Hex::from_bytes([0xff; 32])),
        Err(TrustSetError::TooMany("server pins"))
    );
    let keys = key_pool();
    for key in keys.iter().take(MAX_KEYS) {
        set.add_policy_key(policy_key(key)).unwrap();
    }
    assert_eq!(
        set.add_policy_key(policy_key(&keys[MAX_KEYS])),
        Err(TrustSetError::TooMany("policy keys"))
    );
    set.add_trust_key(trust_key(&keys[MAX_KEYS + 1])).unwrap();
    let bytes = set.encode().unwrap();
    assert!(bytes.len() <= super::trust_set::MAX_PAYLOAD_LEN);
    assert_eq!(TrustSet::decode(&bytes).unwrap(), set);
}

#[test]
fn decoder_rejects_non_canonical_payloads() {
    let f = Fixture::new();
    let mut set = f.set(1, now(), &[f.t1]);
    set.add_server_pin(Sha256Hex::from_bytes([9; 32])).unwrap();
    let bytes = set.encode().unwrap();

    for len in 0..bytes.len() {
        assert!(TrustSet::decode(&bytes[..len]).is_err(), "prefix {len}");
    }
    let mutate = |edit: &dyn Fn(&mut Vec<u8>)| {
        let mut b = bytes.clone();
        edit(&mut b);
        TrustSet::decode(&b)
    };
    assert_eq!(mutate(&|b| b.push(0)), Err(DecodeError::TrailingBytes));
    assert_eq!(
        mutate(&|b| b[0] = 2),
        Err(DecodeError::UnsupportedVersion(2))
    );
    assert_eq!(
        mutate(&|b| b[1..9].copy_from_slice(&0u64.to_be_bytes())),
        Err(DecodeError::Set(TrustSetError::ZeroVersion))
    );
    assert_eq!(
        mutate(&|b| b[9..17].copy_from_slice(&i64::MAX.to_be_bytes())),
        Err(DecodeError::InvalidTimestamp)
    );
    assert_eq!(bytes[17], 2);
    assert_eq!(
        mutate(&|b| b.swap(18, 19)),
        Err(DecodeError::NotAscending("algorithms"))
    );
    assert!(mutate(&|b| b[19] = 1).is_err());
    assert_eq!(
        mutate(&|b| b[19] = 9),
        Err(DecodeError::UnknownCode("signature algorithm"))
    );

    let (a, b_idx) = (find(&bytes, &[7; 32]), find(&bytes, &[9; 32]));
    assert_eq!(b_idx, a + 32);
    assert_eq!(
        mutate(&|b| {
            b[a..a + 32].copy_from_slice(&[9; 32]);
            b[b_idx..b_idx + 32].copy_from_slice(&[7; 32]);
        }),
        Err(DecodeError::NotAscending("server pins"))
    );
    assert_eq!(
        mutate(&|b| b[b_idx..b_idx + 32].copy_from_slice(&[7; 32])),
        Err(DecodeError::NotAscending("server pins"))
    );

    let key_at = 20;
    assert_eq!(bytes[key_at], 1);
    assert_eq!(
        mutate(&|b| b[key_at + 2] = KeyStatus::Retired.code()),
        Err(DecodeError::Set(TrustSetError::StatusNotTrusted(
            KeyStatus::Retired
        )))
    );
    assert!(matches!(
        mutate(&|b| b[key_at + 1] = KeyPurpose::PolicySigning.code()),
        Err(DecodeError::Set(TrustSetError::WrongList { .. }))
    ));
    assert_eq!(
        mutate(&|b| b[key_at] = 0),
        Err(DecodeError::BadCount("trust keys"))
    );
    assert_eq!(
        mutate(&|b| *b.last_mut().unwrap() = 2),
        Err(DecodeError::UnknownCode("update root presence"))
    );
    assert_eq!(
        TrustSet::decode(&vec![1; super::trust_set::MAX_PAYLOAD_LEN + 1]),
        Err(DecodeError::TooLong)
    );
}

#[test]
fn decoder_rejects_non_canonical_envelopes() {
    let f = Fixture::new();
    let envelope = f.sign(&f.set(1, now(), &[f.t1]), &[f.root, f.t1]);
    for len in 0..envelope.len() {
        assert!(SignedTrustSet::decode(&envelope[..len]).is_err());
    }
    let mutate = |edit: &dyn Fn(&mut Vec<u8>)| {
        let mut b = envelope.clone();
        edit(&mut b);
        SignedTrustSet::decode(&b)
    };
    assert_eq!(mutate(&|b| b.push(0)), Err(DecodeError::TrailingBytes));

    let signed = SignedTrustSet::decode(&envelope).unwrap();
    let sigs_at = 1 + 4 + signed.payload().len();
    assert_eq!(envelope[sigs_at], 2);
    let sig_len = 16 + 1 + 96;
    let mut swapped = envelope[..=sigs_at].to_vec();
    swapped.extend_from_slice(&envelope[sigs_at + 1 + sig_len..]);
    swapped.extend_from_slice(&envelope[sigs_at + 1..sigs_at + 1 + sig_len]);
    assert_eq!(
        SignedTrustSet::decode(&swapped),
        Err(DecodeError::NotAscending("signatures"))
    );

    let mut none = envelope[..=sigs_at].to_vec();
    none[sigs_at] = 0;
    assert_eq!(
        SignedTrustSet::decode(&none),
        Err(DecodeError::BadCount("signatures"))
    );
    assert_eq!(
        mutate(&|b| b[1..5].copy_from_slice(&0u32.to_be_bytes())),
        Err(DecodeError::Truncated)
    );
    assert_eq!(
        mutate(&|b| b[1..5].copy_from_slice(&u32::MAX.to_be_bytes())),
        Err(DecodeError::TooLong)
    );
    assert_eq!(
        SignedTrustSet::decode(&vec![1; super::trust_set::MAX_ENVELOPE_LEN + 1]),
        Err(DecodeError::TooLong)
    );
    assert_eq!(
        mutate(&|b| b[5] = 2),
        Err(DecodeError::UnsupportedVersion(2))
    );

    let sigs = signed.signatures();
    assert!(
        SignedTrustSet::from_parts(
            signed.payload().to_vec(),
            vec![sigs[1].clone(), sigs[0].clone()]
        )
        .is_ok()
    );
    assert_eq!(
        SignedTrustSet::from_parts(
            signed.payload().to_vec(),
            vec![sigs[0].clone(), sigs[0].clone()]
        ),
        Err(DecodeError::NotAscending("signatures"))
    );
}

// ---------------------------------------------------------------------------
// The agent acceptance rule
// ---------------------------------------------------------------------------

#[test]
fn first_trust_set_must_be_signed_by_the_pinned_root() {
    let f = Fixture::new();
    let set = f.set(1, now(), &[f.t1]);
    let mut anchor = f.anchor();
    assert_eq!(anchor.trust_version(), 0);
    assert!(anchor.current().is_none());
    assert_eq!(
        anchor.accept(&f.sign(&set, &[f.t1]), now()),
        Err(Rejection::NoTrustedSignature)
    );
    assert_eq!(anchor.trust_version(), 0);
    assert_eq!(
        anchor.accept(&f.sign(&set, &[f.root]), now()).unwrap(),
        &set
    );
    assert_eq!(anchor.trust_version(), 1);
    assert_eq!(anchor.pinned_root(), &f.public(f.root));
}

#[test]
fn chained_endorsement_and_rotation_of_the_trust_set_key() {
    let f = Fixture::new();
    let mut anchor = f.anchor_at_v1();
    anchor
        .accept(
            &f.sign(&f.set(2, plus(now(), 1), &[f.t2]), &[f.t1]),
            plus(now(), 1),
        )
        .unwrap();
    assert_eq!(anchor.trust_version(), 2);
    assert_eq!(
        anchor.accept(
            &f.sign(&f.set(3, plus(now(), 2), &[f.t2]), &[f.t1]),
            plus(now(), 2)
        ),
        Err(Rejection::NoTrustedSignature)
    );
    anchor
        .accept(
            &f.sign(&f.set(3, plus(now(), 2), &[f.t2]), &[f.t2]),
            plus(now(), 2),
        )
        .unwrap();
    anchor
        .accept(
            &f.sign(&f.set(4, plus(now(), 3), &[f.t1]), &[f.root]),
            plus(now(), 3),
        )
        .unwrap();
    assert_eq!(anchor.trust_version(), 4);
}

#[test]
fn dual_signed_set_is_accepted_on_both_sides_of_a_rotation() {
    let f = Fixture::new();
    let envelope = f.sign(&f.set(5, plus(now(), 1), &[f.t2]), &[f.t1, f.t2]);
    let mut knows_t1 = f.anchor_at_v1();
    knows_t1.accept(&envelope, plus(now(), 1)).unwrap();
    let mut knows_t2 = TrustAnchor::with_current(
        f.public(f.root),
        f.set(1, now(), &[f.t2]),
        SkewTolerance::DEFAULT,
    )
    .unwrap();
    knows_t2.accept(&envelope, plus(now(), 1)).unwrap();
}

#[test]
fn rollback_and_replay_are_rejected() {
    let f = Fixture::new();
    let v1 = f.sign(&f.set(1, now(), &[f.t1]), &[f.root]);
    let mut anchor = f.anchor();
    anchor.accept(&v1, now()).unwrap();
    assert_eq!(
        anchor.accept(&v1, now()),
        Err(Rejection::NotNewer {
            current: 1,
            offered: 1
        })
    );
    anchor
        .accept(
            &f.sign(&f.set(3, plus(now(), 1), &[f.t1]), &[f.root]),
            plus(now(), 1),
        )
        .unwrap();
    assert_eq!(
        anchor.accept(
            &f.sign(&f.set(2, plus(now(), 2), &[f.t1]), &[f.root]),
            plus(now(), 2)
        ),
        Err(Rejection::NotNewer {
            current: 3,
            offered: 2
        })
    );
    assert_eq!(anchor.trust_version(), 3);
}

#[test]
fn version_fast_forward_is_capped() {
    let f = Fixture::new();
    let mut anchor = f.anchor_at_v1();
    assert_eq!(
        anchor.accept(
            &f.sign(&f.set(2 + MAX_VERSION_STEP, now(), &[f.t1]), &[f.t1]),
            now()
        ),
        Err(Rejection::VersionJump {
            current: 1,
            offered: 2 + MAX_VERSION_STEP
        })
    );
    assert!(matches!(
        anchor.accept(&f.sign(&f.set(u64::MAX, now(), &[f.t1]), &[f.root]), now()),
        Err(Rejection::VersionJump { .. })
    ));
    anchor
        .accept(
            &f.sign(&f.set(1 + MAX_VERSION_STEP, now(), &[f.t1]), &[f.t1]),
            now(),
        )
        .unwrap();
    assert_eq!(anchor.trust_version(), 1 + MAX_VERSION_STEP);
}

#[test]
fn wrong_or_bad_signatures_are_rejected() {
    let f = Fixture::new();
    let mut anchor = f.anchor_at_v1();
    let set = f.set(2, now(), &[f.t1]);

    let mut stranger = SoftwareSigner::new();
    let other_root = stranger.generate(KeyPurpose::RootCa, P384).unwrap();
    let foreign = SignedTrustSet::sign(&set, &stranger, &[other_root])
        .unwrap()
        .encode();
    assert_eq!(
        anchor.accept(&foreign, now()),
        Err(Rejection::NoTrustedSignature)
    );

    let signed = SignedTrustSet::sign(&set, &f.signer, &[f.root, f.t1]).unwrap();
    assert_eq!(
        anchor.accept(&flip_sig(&signed, f.t1, 0, 0x80), now()),
        Err(Rejection::BadSignature(f.t1))
    );

    let other_payload = f.set(2, plus(now(), -1), &[f.t1]).encode().unwrap();
    let moved = SignedTrustSet::from_parts(
        other_payload,
        SignedTrustSet::sign(&set, &f.signer, &[f.t1])
            .unwrap()
            .signatures()
            .to_vec(),
    )
    .unwrap()
    .encode();
    assert_eq!(
        anchor.accept(&moved, now()),
        Err(Rejection::BadSignature(f.t1))
    );

    let mut both = SoftwareSigner::new();
    let extra = both.generate(KeyPurpose::TrustSet, P384).unwrap();
    let payload = set.encode().unwrap();
    let mut sigs = SignedTrustSet::sign(&set, &f.signer, &[f.t1])
        .unwrap()
        .signatures()
        .to_vec();
    sigs.push(both.sign(&extra, Domain::TrustSet, &payload).unwrap());
    anchor
        .accept(
            &SignedTrustSet::from_parts(payload, sigs).unwrap().encode(),
            now(),
        )
        .unwrap();
    assert_eq!(anchor.trust_version(), 2);
}

#[test]
fn a_signature_from_another_domain_does_not_count() {
    let f = Fixture::new();
    let rng = Rng::new();
    let root = PrivateKey::generate(P384, &rng).unwrap();
    let root_public = PublicKey::from_raw(KeyType::P384, root.raw_public_key()).unwrap();
    let mut anchor = TrustAnchor::new(root_public.clone(), SkewTolerance::DEFAULT).unwrap();
    let payload = f.set(1, now(), &[f.t1]).encode().unwrap();

    let env = |domain: Domain| {
        let sig = Signature::new(
            root_public.kid(),
            P384,
            root.sign(&rng, &domain.message(&payload)).unwrap(),
        )
        .unwrap();
        SignedTrustSet::from_parts(payload.clone(), vec![sig])
            .unwrap()
            .encode()
    };
    assert_eq!(
        anchor.accept(&env(Domain::Policy), now()),
        Err(Rejection::BadSignature(root_public.kid()))
    );
    anchor.accept(&env(Domain::TrustSet), now()).unwrap();
}

#[test]
fn algorithm_claims_must_match_the_trusted_key() {
    let f = Fixture::new();
    let anchor = f.anchor_at_v1();
    let payload = f.set(2, now(), &[f.t1]).encode().unwrap();
    for kid in [f.root, f.t1] {
        let sig = Signature::new(kid, ED, vec![0; 64]).unwrap();
        let envelope = SignedTrustSet::from_parts(payload.clone(), vec![sig])
            .unwrap()
            .encode();
        assert_eq!(
            anchor.check(&envelope, now()),
            Err(Rejection::AlgorithmNotAccepted(ED))
        );
    }
}

#[test]
fn a_mislabelled_signature_by_a_known_key_rejects_even_beside_a_valid_one() {
    let f = Fixture::new();
    let anchor = f.anchor_at_v1();
    for (good_kid, bogus_kid) in [(f.t1, f.root), (f.root, f.t1)] {
        let good = f.sign(&f.set(2, now(), &[f.t1]), &[good_kid]);
        let bogus = Signature::new(bogus_kid, ED, vec![0; 64]).unwrap();
        assert_eq!(
            anchor.check(&with_extra_signature(&good, bogus), now()),
            Err(Rejection::AlgorithmNotAccepted(ED))
        );
    }
}

#[test]
fn a_bad_signature_by_an_expired_known_key_still_rejects() {
    let f = Fixture::new();
    let expired = Validity::new(plus(now(), -2 * DAY), plus(now(), -DAY)).unwrap();
    let anchor = f.anchor_with_trust_keys(plus(now(), -3 * DAY), &[(f.t1, expired)]);
    let signed =
        SignedTrustSet::sign(&f.set(2, now(), &[f.t2]), &f.signer, &[f.root, f.t1]).unwrap();
    assert!(anchor.check(&signed.encode(), now()).is_ok());
    assert_eq!(
        anchor.check(&flip_sig(&signed, f.t1, 5, 1), now()),
        Err(Rejection::BadSignature(f.t1))
    );
}

#[test]
fn the_first_out_of_window_signer_is_reported() {
    let f = Fixture::new();
    let early = Validity::new(plus(now(), -3 * DAY), plus(now(), -2 * DAY)).unwrap();
    let late = Validity::new(plus(now(), -2 * DAY), plus(now(), -DAY)).unwrap();
    let anchor = f.anchor_with_trust_keys(plus(now(), -4 * DAY), &[(f.t1, early), (f.t2, late)]);
    let envelope = f.sign(&f.set(2, now(), &[f.t1]), &[f.t1, f.t2]);
    let first = f.t1.min(f.t2);
    let win = if first == f.t1 { early } else { late };
    assert_eq!(
        anchor.check(&envelope, now()),
        Err(Rejection::SignerNotValid(
            first,
            TimeError::Expired {
                not_after: win.not_after()
            }
        ))
    );
}

#[test]
fn anchor_refuses_a_current_set_without_trust_keys() {
    let f = Fixture::new();
    let empty = TrustSet::new(1, now(), &[P384]).unwrap();
    assert_eq!(
        TrustAnchor::with_current(f.public(f.root), empty, SkewTolerance::DEFAULT).err(),
        Some(TrustSetError::NoTrustKeys)
    );
}

#[test]
fn signing_key_validity_allows_skew_and_no_more() {
    let f = Fixture::new();
    let win = Validity::new(plus(now(), -DAY), now()).unwrap();
    let anchor = f.anchor_with_trust_keys(plus(now(), -3 * DAY), &[(f.t1, win)]);
    let v2 = f.sign(&f.set(2, plus(now(), -DAY), &[f.t1]), &[f.t1]);

    assert!(anchor.check(&v2, plus(now(), 5 * MINUTE)).is_ok());
    assert_eq!(
        anchor.check(&v2, plus(now(), 5 * MINUTE + 1)),
        Err(Rejection::SignerNotValid(
            f.t1,
            TimeError::Expired { not_after: now() }
        ))
    );

    let early = plus(now(), -DAY - 5 * MINUTE - 1);
    let v2_early = f.sign(&f.set(2, plus(early, -DAY), &[f.t1]), &[f.t1]);
    assert_eq!(
        anchor.check(&v2_early, early),
        Err(Rejection::SignerNotValid(
            f.t1,
            TimeError::NotYetValid {
                not_before: plus(now(), -DAY)
            }
        ))
    );

    let much_later = plus(now(), 3650 * DAY);
    assert!(
        anchor
            .check(
                &f.sign(&f.set(2, much_later, &[f.t2]), &[f.root]),
                much_later
            )
            .is_ok()
    );
    assert!(
        anchor
            .check(
                &f.sign(&f.set(2, much_later, &[f.t2]), &[f.root, f.t1]),
                much_later
            )
            .is_ok()
    );
}

#[test]
fn issue_time_rules() {
    let f = Fixture::new();
    let mut anchor = f.anchor_at_v1();
    let skew = 5 * MINUTE;
    assert_eq!(
        anchor.check(
            &f.sign(&f.set(2, plus(now(), skew + 1), &[f.t1]), &[f.t1]),
            now()
        ),
        Err(Rejection::IssuedInFuture)
    );
    assert!(
        anchor
            .check(
                &f.sign(&f.set(2, plus(now(), skew), &[f.t1]), &[f.t1]),
                now()
            )
            .is_ok()
    );
    assert_eq!(
        anchor.accept(&f.sign(&f.set(2, plus(now(), -1), &[f.t1]), &[f.t1]), now()),
        Err(Rejection::IssuedBeforeCurrent)
    );
    anchor
        .accept(&f.sign(&f.set(2, now(), &[f.t1]), &[f.t1]), now())
        .unwrap();
}

#[test]
fn rejection_leaves_the_anchor_unchanged() {
    let f = Fixture::new();
    let mut anchor = f.anchor_at_v1();
    let before = anchor.current().cloned();
    assert!(matches!(
        anchor.accept(b"\x01garbage", now()),
        Err(Rejection::Malformed(_))
    ));
    assert!(anchor.accept(&[], now()).is_err());
    assert!(
        anchor
            .accept(&f.sign(&f.set(1, now(), &[f.t2]), &[f.root]), now())
            .is_err()
    );
    assert_eq!(anchor.current().cloned(), before);
}

#[test]
fn anchor_requires_a_p384_root() {
    let ed = PublicKey::from_spki_der(&hex(KAT_ED25519_SPKI)).unwrap();
    assert_eq!(
        TrustAnchor::new(ed, SkewTolerance::DEFAULT).err(),
        Some(TrustSetError::Key(KeyError::KeyTypeMismatch))
    );
}

// ---------------------------------------------------------------------------
// Verifying other domains against a trust set
// ---------------------------------------------------------------------------

#[test]
fn trust_set_verifies_policy_and_unlock_signatures() {
    let f = Fixture::new();
    let set = f.set(1, now(), &[f.t1]);
    let skew = SkewTolerance::DEFAULT;

    let policy_sig = f.signer.sign(&f.policy, Domain::Policy, b"bundle").unwrap();
    assert_eq!(
        set.verify(Domain::Policy, b"bundle", &policy_sig, now(), skew)
            .unwrap()
            .kid(),
        f.policy
    );
    assert_eq!(
        set.verify(Domain::Policy, b"other", &policy_sig, now(), skew),
        Err(VerifyError::BadSignature)
    );
    assert_eq!(
        set.verify(Domain::Unlock, b"bundle", &policy_sig, now(), skew),
        Err(VerifyError::UnknownKey(f.policy))
    );
    assert_eq!(
        set.verify(Domain::TrustSet, b"bundle", &policy_sig, now(), skew),
        Err(VerifyError::UnknownKey(f.policy))
    );

    let unlock_sig = f.signer.sign(&f.unlock, Domain::Unlock, b"token").unwrap();
    assert!(
        set.verify(Domain::Unlock, b"token", &unlock_sig, now(), skew)
            .is_ok()
    );
    let later = plus(year().not_after(), 5 * MINUTE + 1);
    assert!(matches!(
        set.verify(Domain::Unlock, b"token", &unlock_sig, later, skew),
        Err(VerifyError::Time(TimeError::Expired { .. }))
    ));

    let lie = Signature::new(f.policy, ED, vec![0; 64]).unwrap();
    assert_eq!(
        set.verify(Domain::Policy, b"bundle", &lie, now(), skew),
        Err(VerifyError::AlgorithmMismatch)
    );

    let mut p384_only = TrustSet::new(1, now(), &[P384]).unwrap();
    p384_only.add_trust_key(f.listed(f.t1, year())).unwrap();
    let ed_claim = Signature::new(f.t1, ED, vec![0; 64]).unwrap();
    assert_eq!(
        p384_only.verify(Domain::TrustSet, b"x", &ed_claim, now(), skew),
        Err(VerifyError::AlgorithmNotAccepted(ED))
    );
    assert_eq!(
        p384_only.verify(Domain::Unlock, b"token", &unlock_sig, now(), skew),
        Err(VerifyError::UnknownKey(f.unlock))
    );
}

#[test]
fn server_pins() {
    let ca = hex(KAT_P384_SPKI);
    let mut set = TrustSet::new(1, now(), &[P384]).unwrap();
    assert!(!set.pins(&ca));
    set.add_server_pin(spki_sha256(&ca)).unwrap();
    assert!(set.pins(&ca));
    assert!(!set.pins(&hex(KAT_ED25519_SPKI)));
}

#[test]
fn errors_display() {
    let kid = Kid::from_bytes([0xab; 16]);
    for text in [
        Rejection::NoTrustedSignature.to_string(),
        Rejection::BadSignature(kid).to_string(),
        Rejection::NotNewer {
            current: 3,
            offered: 2,
        }
        .to_string(),
        Rejection::VersionJump {
            current: 1,
            offered: u64::MAX,
        }
        .to_string(),
        Rejection::Malformed(DecodeError::Truncated).to_string(),
        TrustSetError::WrongList {
            list: "trust keys",
            purpose: KeyPurpose::Escrow,
        }
        .to_string(),
        SignerError::WrongPurpose {
            purpose: KeyPurpose::PolicySigning,
            domain: Domain::TrustSet,
        }
        .to_string(),
        KeyError::IllegalTransition {
            from: KeyStatus::Retired,
            to: KeyStatus::Active,
        }
        .to_string(),
        TimeError::Expired { not_after: now() }.to_string(),
        VerifyError::UnknownKey(kid).to_string(),
    ] {
        assert!(!text.is_empty());
    }
    assert_eq!(
        Rejection::NotNewer {
            current: 3,
            offered: 2
        }
        .to_string(),
        "trust version 2 is not newer than the current 3"
    );
    assert_eq!(
        SignerError::WrongPurpose {
            purpose: KeyPurpose::PolicySigning,
            domain: Domain::TrustSet
        }
        .to_string(),
        "a policy-signing key may not sign palisade-trustset-v1"
    );
    assert_eq!(format!("{kid:?}"), "Kid(abababababababababababababababab)");
}

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

fn key_pool() -> &'static [PublicKey] {
    static POOL: OnceLock<Vec<PublicKey>> = OnceLock::new();
    POOL.get_or_init(|| {
        let rng = &Rng::new();
        [(P384, MAX_KEYS + 8), (ED, 8)]
            .into_iter()
            .flat_map(|(alg, n)| {
                (0..n).map(move |_| {
                    let p = PrivateKey::generate(alg, rng).unwrap();
                    PublicKey::from_raw(alg.key_algorithm().key_type(), p.raw_public_key()).unwrap()
                })
            })
            .collect()
    })
}

fn trust_key(key: &PublicKey) -> TrustedKey {
    TrustedKey::new(
        key.clone(),
        KeyPurpose::TrustSet,
        P384,
        KeyStatus::Active,
        year(),
    )
    .unwrap()
}

fn policy_key(key: &PublicKey) -> TrustedKey {
    let alg = match key.key_type() {
        KeyType::P384 => P384,
        KeyType::Ed25519 => ED,
    };
    TrustedKey::new(
        key.clone(),
        KeyPurpose::PolicySigning,
        alg,
        KeyStatus::Retiring,
        year(),
    )
    .unwrap()
}

prop_compose! {
    fn arb_set()(
        version in 1u64..,
        issued in Timestamp::MIN.unix_micros()..=Timestamp::MAX.unix_micros(),
        n_trust in 1usize..4,
        n_policy in 0usize..4,
        n_ed in 0usize..3,
        pins in proptest::collection::btree_set(any::<[u8; 32]>(), 0..4),
        update in proptest::option::of((any::<u64>(), any::<[u8; 32]>())),
    ) -> TrustSet {
        let keys = key_pool();
        let mut set = TrustSet::new(version, Timestamp::from_unix_micros(issued).unwrap(), &[P384, ED]).unwrap();
        for key in &keys[..n_trust] { set.add_trust_key(trust_key(key)).unwrap(); }
        for key in &keys[n_trust..n_trust + n_policy] { set.add_policy_key(policy_key(key)).unwrap(); }
        for key in &keys[MAX_KEYS + 8..MAX_KEYS + 8 + n_ed] {
            set.add_unlock_key(TrustedKey::new(key.clone(), KeyPurpose::UnlockToken, ED, KeyStatus::Active, year()).unwrap()).unwrap();
        }
        for pin in pins { set.add_server_pin(Sha256Hex::from_bytes(pin)).unwrap(); }
        if let Some((version, sha)) = update {
            set.set_update_root(UpdateRootPointer { version, sha256: Sha256Hex::from_bytes(sha) });
        }
        set
    }
}

fn sample_envelope() -> &'static (Vec<u8>, PublicKey) {
    static SAMPLE: OnceLock<(Vec<u8>, PublicKey)> = OnceLock::new();
    SAMPLE.get_or_init(|| {
        let f = Fixture::new();
        let mut set = f.set(1, now(), &[f.t1, f.t2]);
        set.set_update_root(UpdateRootPointer {
            version: 1,
            sha256: Sha256Hex::from_bytes([5; 32]),
        });
        (f.sign(&set, &[f.root, f.t1]), f.public(f.root))
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(
        std::env::var("PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(2_000)
    ))]

    #[test]
    fn valid_sets_round_trip(set in arb_set()) {
        let bytes = set.encode().unwrap();
        let decoded = TrustSet::decode(&bytes).unwrap();
        prop_assert_eq!(decoded.encode().unwrap(), bytes);
        prop_assert_eq!(decoded, set);
    }

    #[test]
    fn decoders_never_panic_on_random_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = TrustSet::decode(&bytes);
        let _ = SignedTrustSet::decode(&bytes);
    }

    #[test]
    fn mutated_envelopes_are_canonical_or_rejected(
        flips in proptest::collection::vec((any::<prop::sample::Index>(), 1u8..), 1..4),
        cut in proptest::option::of(any::<prop::sample::Index>()),
    ) {
        let (envelope, root) = sample_envelope();
        let mut bytes = envelope.clone();
        for (at, mask) in &flips {
            let i = at.index(bytes.len());
            bytes[i] ^= mask;
        }
        if let Some(cut) = cut {
            bytes.truncate(cut.index(bytes.len()));
        }
        if let Ok(signed) = SignedTrustSet::decode(&bytes) {
            prop_assert_eq!(signed.encode(), bytes.clone());
        }
        let mut anchor = TrustAnchor::new(root.clone(), SkewTolerance::DEFAULT).unwrap();
        if anchor.accept(&bytes, now()).is_ok() {
            let original = SignedTrustSet::decode(envelope).unwrap();
            let accepted = SignedTrustSet::decode(&bytes).unwrap();
            prop_assert_eq!(original.payload(), accepted.payload());
        }
    }
}

// ---------------------------------------------------------------------------
// Renewal, expiry alerts, rotation plans and adoption
// ---------------------------------------------------------------------------

#[test]
fn renewal_is_due_at_two_thirds_of_the_lifetime_without_jitter() {
    let p = RenewalPolicy::default();
    assert_eq!(p.renewal_time(window(90), 0), plus(now(), 60 * DAY));
    assert_eq!(
        p.renewal_time(Validity::new(now(), plus(now(), 10 * MINUTE)).unwrap(), 0),
        plus(now(), 400 * SECOND)
    );
    assert_eq!(
        p.renewal_time(Validity::new(now(), now()).unwrap(), u32::MAX),
        now()
    );
}

#[test]
fn jitter_only_brings_renewal_forward_by_at_most_a_tenth() {
    let (p, v) = (RenewalPolicy::DEFAULT, window(90));
    let (latest, earliest) = (p.renewal_time(v, 0), p.renewal_time(v, u32::MAX));
    assert!(
        earliest < latest
            && earliest > plus(now(), 51 * DAY)
            && earliest < plus(now(), 51 * DAY + SECOND)
    );
    assert_eq!(
        p.renewal_time(v, 1 << 31),
        plus(now(), 60 * DAY - 9 * DAY / 2)
    );
}

#[test]
fn renewal_time_saturates_at_the_end_of_the_timestamp_range() {
    let at = RenewalPolicy::DEFAULT.renewal_time(
        Validity::new(Timestamp::MIN, Timestamp::MAX).unwrap(),
        u32::MAX,
    );
    assert!(at > Timestamp::MIN && at < Timestamp::MAX);
}

#[test]
fn retry_backs_off_exponentially_to_six_hours() {
    let p = RenewalPolicy::DEFAULT;
    for (attempt, secs) in [
        (0, 0),
        (1, 60),
        (2, 120),
        (9, 60 * 256),
        (10, 6 * 3600),
        (u32::MAX, 6 * 3600),
    ] {
        assert_eq!(p.retry_delay(attempt), Duration::from_secs(secs));
    }
}

#[test]
fn renewal_policy_refuses_bad_back_off() {
    let m = Duration::from_secs(60);
    assert_eq!(
        RenewalPolicy::new(Duration::ZERO, m, m),
        Err(LifecycleError::BadBackoff)
    );
    assert_eq!(
        RenewalPolicy::new(m * 2, m, m),
        Err(LifecycleError::BadBackoff)
    );
    assert_eq!(RenewalPolicy::new(m, m, m).unwrap().retry_delay(5), m);
    assert!(!LifecycleError::BadBackoff.to_string().is_empty());
}

#[test]
fn renewal_status_waits_renews_alerts_and_expires() {
    let (p, v) = (RenewalPolicy::DEFAULT, window(30));
    let renew_at = p.renewal_time(v, 0);
    let seven_left = plus(v.not_after(), -7 * DAY);
    let under = plus(seven_left, 1);
    for (t, fails, want) in [
        (plus(renew_at, -1), 0, RenewalStatus::Wait),
        (renew_at, 0, RenewalStatus::Due),
        (renew_at, 3, RenewalStatus::Due),
        (seven_left, 3, RenewalStatus::Due),
        (under, 3, RenewalStatus::Alert),
        (under, 0, RenewalStatus::Due),
        (v.not_after(), 1, RenewalStatus::Alert),
        (plus(v.not_after(), 1), 0, RenewalStatus::Expired),
    ] {
        assert_eq!(p.status(v, renew_at, t, fails), want);
    }
}

#[test]
fn ten_minute_certificates_renew_without_a_gap() {
    let p = RenewalPolicy::new(
        Duration::from_secs(5),
        Duration::from_secs(30),
        Duration::from_secs(120),
    )
    .unwrap();
    let lifetime = 10 * MINUTE;
    let (mut cert, mut jitter, mut failures, mut t, mut renewals) = (
        Validity::new(now(), plus(now(), lifetime)).unwrap(),
        0x9e37_79b9u32,
        0u32,
        now(),
        0,
    );
    let mut renew_at = p.renewal_time(cert, jitter);
    while t < plus(now(), 3 * HOUR) {
        assert!(cert.contains(t), "no valid certificate at {t}");
        match p.status(cert, renew_at, t, failures) {
            RenewalStatus::Wait => t = renew_at,
            RenewalStatus::Due | RenewalStatus::Alert => {
                if renewals % 3 == 0 && failures < 2 {
                    failures += 1;
                    t = plus(t, micros_of(p.retry_delay(failures)));
                } else {
                    cert = Validity::new(t, plus(t, lifetime)).unwrap();
                    jitter = jitter.wrapping_mul(0x0101_0101).wrapping_add(7);
                    renew_at = p.renewal_time(cert, jitter);
                    failures = 0;
                    renewals += 1;
                }
            }
            RenewalStatus::Expired => panic!("certificate expired at {t}"),
        }
    }
    assert!(renewals > 25);
}

#[test]
fn expiry_alerts_fire_at_30_14_5_and_1_days() {
    let (a, end) = (ExpiryAlerts::default(), plus(now(), 100 * DAY));
    for (days_left, want) in [
        (31, ExpiryAlert::None),
        (30, ExpiryAlert::Within(Duration::from_secs(30 * 86_400))),
        (15, ExpiryAlert::Within(Duration::from_secs(30 * 86_400))),
        (14, ExpiryAlert::Within(Duration::from_secs(14 * 86_400))),
        (5, ExpiryAlert::Within(Duration::from_secs(5 * 86_400))),
        (1, ExpiryAlert::Within(Duration::from_secs(86_400))),
        (0, ExpiryAlert::Within(Duration::from_secs(86_400))),
    ] {
        assert_eq!(a.alert(end, plus(end, -days_left * DAY)), want);
    }
    assert_eq!(a.alert(end, plus(end, 1)), ExpiryAlert::Expired);
    assert_eq!(a.thresholds().len(), 4);
}

#[test]
fn expiry_alert_thresholds_are_configurable_but_never_empty() {
    let h = Duration::from_secs(3600);
    assert_eq!(
        ExpiryAlerts::new(&[h, h * 48]).unwrap().thresholds(),
        &[h * 48, h]
    );
    for bad in [
        &[][..],
        &[h, h][..],
        &[Duration::ZERO][..],
        &[h; ExpiryAlerts::MAX_THRESHOLDS + 1][..],
    ] {
        assert_eq!(ExpiryAlerts::new(bad), Err(LifecycleError::BadThresholds));
    }
    assert!(ExpiryAlerts::new(&(1..=16).map(|i| h * i).collect::<Vec<_>>()).is_ok());
}

#[test]
fn server_tls_rotation_needs_fourteen_days_of_staging() {
    let switch = plus(now(), 14 * DAY);
    assert_eq!(
        RotationPlan::server_tls(plus(now(), 1), switch, switch),
        Err(LifecycleError::LeadTooShort)
    );
    assert_eq!(
        RotationPlan::server_tls(now(), switch, plus(switch, -1)),
        Err(LifecycleError::OverlapTooShort)
    );
    let plan = RotationPlan::server_tls(now(), switch, plus(switch, 7 * DAY)).unwrap();
    for (t, phase) in [
        (plus(now(), -1), RotationPhase::Planned),
        (now(), RotationPhase::Staged),
        (plus(switch, -1), RotationPhase::Staged),
        (switch, RotationPhase::Overlap),
        (plus(switch, 7 * DAY), RotationPhase::Complete),
    ] {
        assert_eq!(plan.phase(t), phase);
    }
    assert_eq!(
        (plan.staged_at(), plan.switch_at(), plan.retire_at()),
        (now(), switch, plus(switch, 7 * DAY))
    );
}

#[test]
fn issuing_ca_overlap_covers_the_longest_certificate_plus_grace() {
    let (lifetime, grace) = (
        Duration::from_secs(90 * 86_400),
        Duration::from_secs(7 * 86_400),
    );
    let plan = RotationPlan::issuing_ca(now(), now(), lifetime, grace).unwrap();
    assert_eq!(plan.retire_at(), plus(now(), 97 * DAY));
    assert_eq!(plan.phase(now()), RotationPhase::Overlap);
    assert_eq!(
        RotationPlan::issuing_ca(plus(now(), 1), now(), lifetime, grace),
        Err(LifecycleError::LeadTooShort)
    );
    assert!(
        Validity::new(plus(now(), -1), plus(now(), 90 * DAY - 1))
            .unwrap()
            .not_after()
            < plan.retire_at()
    );
    assert_eq!(
        RotationPlan::issuing_ca(now(), now(), Duration::MAX, grace)
            .unwrap()
            .retire_at(),
        Timestamp::MAX
    );
}

#[test]
fn unlock_token_keys_stay_accepted_for_the_longest_token() {
    let plan = RotationPlan::unlock_token(now(), Duration::from_secs(8 * 3600));
    assert_eq!(plan.phase(now()), RotationPhase::Overlap);
    assert_eq!(
        plan.phase(plus(now(), 8 * HOUR - 1)),
        RotationPhase::Overlap
    );
    assert_eq!(plan.phase(plus(now(), 8 * HOUR)), RotationPhase::Complete);
}

#[test]
fn rotation_errors_have_messages() {
    for e in [
        LifecycleError::BadBackoff,
        LifecycleError::BadThresholds,
        LifecycleError::LeadTooShort,
        LifecycleError::OverlapTooShort,
    ] {
        assert!(!e.to_string().is_empty());
    }
}

#[test]
fn adoption_counts_silent_devices_as_not_adopted() {
    let a = Adoption::measure(5, [Some(5), Some(6), None, Some(4)]);
    assert_eq!((a.target(), a.adopted(), a.total()), (5, 2, 4));
    assert!(!a.complete());
    assert!(Adoption::measure(5, [Some(5), Some(7)]).complete());
    assert!(Adoption::measure(5, []).complete());
}
