#![allow(clippy::indexing_slicing)]

use std::str::FromStr;
use std::sync::Arc;

use palisade_fileid::authenticode::{CertSummary, Curve, DigestAlgorithm, KeyAlgorithm};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::{CertificateError, Error as TlsError, RootCertStore};

use super::*;
use crate::events::{HostId, TenantId, Uuid7};
use crate::pki::{KeyPurpose, SignatureAlgorithm, SoftwareSigner};

/// The full `ring` provider. rustls 0.23.48 deprecates it for lacking
/// post-quantum key exchange; ADR 0008 keeps `ring`, and these tests only
/// verify certificate chains, which no key exchange group affects.
#[expect(
    deprecated,
    reason = "ADR 0008 keeps ring; chain checks use no key exchange"
)]
fn default_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

const P384: SignatureAlgorithm = SignatureAlgorithm::EcdsaP384Sha384;
const SECOND: i64 = 1_000_000;
const DAY: i64 = 86_400 * SECOND;
const SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";
const CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";

fn now() -> Timestamp {
    Timestamp::from_str("2026-11-24T00:00:00.000000Z").unwrap()
}

fn plus(t: Timestamp, micros: i64) -> Timestamp {
    Timestamp::from_unix_micros(t.unix_micros() + micros).unwrap()
}

fn window(from_days: i64, to_days: i64) -> Validity {
    Validity::new(plus(now(), from_days * DAY), plus(now(), to_days * DAY)).unwrap()
}

fn unix(t: Timestamp) -> UnixTime {
    UnixTime::since_unix_epoch(std::time::Duration::from_secs(
        u64::try_from(t.unix_micros() / SECOND).unwrap(),
    ))
}

fn device_id() -> HostId {
    HostId(Uuid7::from_str("019a0000-0000-7000-8000-000000000001").unwrap())
}

fn tenant_id() -> TenantId {
    TenantId(Uuid7::from_str("019a0000-0000-7000-8000-0000000000aa").unwrap())
}

fn dns(names: &[&str]) -> Vec<DnsName> {
    names.iter().map(|n| n.parse().unwrap()).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn leaf_key(signer: &mut SoftwareSigner) -> PublicKey {
    let kid = signer.generate(KeyPurpose::ServerTls, P384).unwrap();
    signer.public_key(&kid).unwrap()
}

struct Pki {
    signer: SoftwareSigner,
    root: CaCertificate,
    issuing: CaCertificate,
    device_key: PublicKey,
    relay_key: PublicKey,
    server_key: PublicKey,
}

impl Pki {
    fn new() -> Self {
        let mut signer = SoftwareSigner::new();
        let root_kid = signer.generate(KeyPurpose::RootCa, P384).unwrap();
        let issuing_kid = signer.generate(KeyPurpose::IssuingCa, P384).unwrap();
        let root = CaCertificate::self_signed_root(
            &signer,
            &root_kid,
            "Palisade Test Root",
            window(-10, 3650),
        )
        .unwrap();
        let issuing_key = signer.public_key(&issuing_kid).unwrap();
        let issuing = CaCertificate::issuing_ca(
            &signer,
            &root,
            &issuing_key,
            "Palisade Test Issuing CA 1",
            window(-5, 1000),
        )
        .unwrap();
        let (device_key, relay_key, server_key) = (
            leaf_key(&mut signer),
            leaf_key(&mut signer),
            leaf_key(&mut signer),
        );
        Self {
            signer,
            root,
            issuing,
            device_key,
            relay_key,
            server_key,
        }
    }

    fn device(&self) -> LeafCertificate {
        LeafCertificate::device(
            &self.signer,
            &self.issuing,
            &self.device_key,
            device_id(),
            tenant_id(),
            window(-1, 29),
        )
        .unwrap()
    }

    fn relay(&self) -> LeafCertificate {
        LeafCertificate::relay(
            &self.signer,
            &self.issuing,
            &self.relay_key,
            device_id(),
            tenant_id(),
            &dns(&["relay.example.org"]),
            window(-1, 90),
        )
        .unwrap()
    }

    fn server(&self) -> LeafCertificate {
        LeafCertificate::server(
            &self.signer,
            &self.issuing,
            &self.server_key,
            &dns(&["palisade.example.org", "palisade"]),
            window(-1, 365),
        )
        .unwrap()
    }

    fn crl(&self, ca: &CaCertificate, num: u64, days: i64, revoked: &[Revoked]) -> Vec<u8> {
        revocation_list(
            &self.signer,
            ca,
            num,
            now(),
            plus(now(), days * DAY),
            revoked,
        )
        .unwrap()
    }
}

fn roots(anchors: &[&[u8]]) -> Arc<RootCertStore> {
    let mut store = RootCertStore::empty();
    for der in anchors {
        store.add(CertificateDer::from(der.to_vec())).unwrap();
    }
    Arc::new(store)
}

fn verify_client(
    anchors: &[&[u8]],
    leaf: &[u8],
    intermediates: &[&[u8]],
    crls: &[Vec<u8>],
    at: Timestamp,
) -> Result<(), TlsError> {
    let mut builder =
        WebPkiClientVerifier::builder_with_provider(roots(anchors), Arc::new(default_provider()));
    if !crls.is_empty() {
        builder = builder
            .with_crls(
                crls.iter()
                    .map(|c| CertificateRevocationListDer::from(c.clone())),
            )
            .enforce_revocation_expiration();
    }
    let inter: Vec<_> = intermediates
        .iter()
        .map(|d| CertificateDer::from(d.to_vec()))
        .collect();
    builder
        .build()
        .unwrap()
        .verify_client_cert(&CertificateDer::from(leaf.to_vec()), &inter, unix(at))
        .map(|_| ())
}

fn verify_server(
    anchors: &[&[u8]],
    leaf: &[u8],
    intermediates: &[&[u8]],
    name: &str,
    at: Timestamp,
) -> Result<(), TlsError> {
    let verifier =
        WebPkiServerVerifier::builder_with_provider(roots(anchors), Arc::new(default_provider()))
            .build()
            .unwrap();
    let inter: Vec<_> = intermediates
        .iter()
        .map(|d| CertificateDer::from(d.to_vec()))
        .collect();
    verifier
        .verify_server_cert(
            &CertificateDer::from(leaf.to_vec()),
            &inter,
            &ServerName::try_from(name.to_owned()).unwrap(),
            &[],
            unix(at),
        )
        .map(|_| ())
}

fn cert_error(e: TlsError) -> CertificateError {
    match e {
        TlsError::InvalidCertificate(c) => c,
        other => panic!("expected a certificate error, got {other:?}"),
    }
}

fn summary(der: &[u8]) -> CertSummary {
    CertSummary::from_der(der).unwrap()
}

fn ekus(c: &CertSummary) -> Vec<String> {
    c.extended_key_usage
        .as_ref()
        .map(|v| v.iter().map(|e| e.oid.to_string()).collect())
        .unwrap_or_default()
}

fn san_uris(der: &[u8]) -> Vec<String> {
    let (mut out, mut i) = (Vec::new(), 0);
    while i + 2 < der.len() {
        if der[i] == 0x86 && der[i + 1] < 0x80 {
            let len = usize::from(der[i + 1]);
            if let Some(bytes) = der.get(i + 2..i + 2 + len)
                && let Ok(s) = std::str::from_utf8(bytes)
                && s.starts_with("urn:palisade:")
            {
                out.push(s.to_owned());
                i += 2 + len;
                continue;
            }
        }
        i += 1;
    }
    out
}

// ---------------------------------------------------------------------------
// The hierarchy
// ---------------------------------------------------------------------------

#[test]
fn hierarchy_verifies_with_webpki() {
    let pki = Pki::new();
    let (root, issuing) = (pki.root.der(), pki.issuing.der());
    verify_client(&[root], pki.device().der(), &[issuing], &[], now()).unwrap();
    verify_client(&[root], pki.relay().der(), &[issuing], &[], now()).unwrap();
    verify_server(
        &[root],
        pki.relay().der(),
        &[issuing],
        "relay.example.org",
        now(),
    )
    .unwrap();
    for name in ["palisade.example.org", "palisade"] {
        verify_server(&[root], pki.server().der(), &[issuing], name, now()).unwrap();
    }
    assert_eq!(
        cert_error(verify_client(&[root], pki.device().der(), &[], &[], now()).unwrap_err()),
        CertificateError::UnknownIssuer
    );
}

#[test]
fn ca_certificates_carry_the_profile() {
    let pki = Pki::new();
    let root = summary(pki.root.der());
    assert!(root.is_self_signed && root.subject.der == root.issuer.der);
    assert_eq!(root.subject.common_name(), Some("Palisade Test Root"));
    let bc = root.basic_constraints.unwrap();
    assert!(bc.ca && bc.path_len == Some(1));
    assert_eq!(
        root.key_usage.unwrap().names().collect::<Vec<_>>(),
        ["key_cert_sign", "crl_sign"]
    );
    assert_eq!(root.public_key_alg, KeyAlgorithm::Ec(Curve::P384));
    assert_eq!(
        root.sig_alg,
        palisade_fileid::authenticode::SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384)
    );
    assert_eq!(
        (root.serial.len(), root.serial),
        (32, hex(pki.root.serial()))
    );
    assert_eq!(
        root.spki_sha256,
        pki.root.public_key().spki_sha256().to_string()
    );
    let ski = root.subject_key_id.clone().unwrap();
    assert_eq!(ski.len(), 40);
    assert!(
        pki.root
            .public_key()
            .spki_sha256()
            .to_string()
            .starts_with(&ski)
    );
    assert!(pki.root.kid().to_string().starts_with(&ski[..32]));

    let issuing = summary(pki.issuing.der());
    assert!(!issuing.is_self_signed && issuing.issuer.der == root.subject.der);
    assert_eq!(
        (
            issuing.authority_key_id,
            issuing.basic_constraints.unwrap().path_len
        ),
        (Some(ski), Some(0))
    );
    assert_eq!(
        issuing.not_before,
        pki.issuing.validity().not_before().unix_micros() / SECOND
    );
    assert_eq!(
        issuing.not_after,
        pki.issuing.validity().not_after().unix_micros() / SECOND
    );
    assert!(issuing.unhandled_critical_extensions.is_empty());
    assert_eq!(
        (pki.issuing.purpose(), pki.issuing.name()),
        (KeyPurpose::IssuingCa, "Palisade Test Issuing CA 1")
    );
}

#[test]
fn leaves_carry_their_profile() {
    let pki = Pki::new();
    let issuing = summary(pki.issuing.der());

    let device = pki.device();
    assert_eq!(device.profile(), LeafProfile::Device);
    let d = summary(device.der());
    assert_eq!(
        d.subject.common_name(),
        Some("019a0000-0000-7000-8000-000000000001")
    );
    assert_eq!(ekus(&d), [CLIENT_AUTH]);
    assert!(!d.basic_constraints.unwrap().ca);
    assert_eq!(
        d.key_usage.unwrap().names().collect::<Vec<_>>(),
        ["digital_signature"]
    );
    assert_eq!(
        (d.authority_key_id, d.spki_sha256, d.serial),
        (
            issuing.subject_key_id,
            pki.device_key.spki_sha256().to_string(),
            hex(device.serial())
        )
    );
    assert_eq!(
        san_uris(device.der()),
        [
            "urn:palisade:device:019a0000-0000-7000-8000-000000000001",
            "urn:palisade:tenant:019a0000-0000-7000-8000-0000000000aa"
        ]
    );

    let relay = pki.relay();
    assert_eq!(ekus(&summary(relay.der())), [SERVER_AUTH, CLIENT_AUTH]);
    assert_eq!(
        san_uris(relay.der()),
        [
            "urn:palisade:relay:019a0000-0000-7000-8000-000000000001",
            "urn:palisade:tenant:019a0000-0000-7000-8000-0000000000aa"
        ]
    );

    let server = pki.server();
    let s = summary(server.der());
    assert_eq!(
        (ekus(&s), s.subject.common_name()),
        (vec![SERVER_AUTH.to_owned()], Some("palisade.example.org"))
    );
    assert!(san_uris(server.der()).is_empty());
}

#[test]
fn extended_key_usage_keeps_devices_out_of_server_roles() {
    let pki = Pki::new();
    let e1 = verify_server(
        &[pki.root.der()],
        pki.device().der(),
        &[pki.issuing.der()],
        "palisade.example.org",
        now(),
    )
    .unwrap_err();
    let e2 = verify_client(
        &[pki.root.der()],
        pki.server().der(),
        &[pki.issuing.der()],
        &[],
        now(),
    )
    .unwrap_err();
    for e in [e1, e2] {
        assert!(matches!(
            cert_error(e),
            CertificateError::InvalidPurpose | CertificateError::InvalidPurposeContext { .. }
        ));
    }
}

#[test]
fn validity_is_enforced_by_the_verifier() {
    let pki = Pki::new();
    let device = pki.device();
    let (root, issuing) = (pki.root.der(), pki.issuing.der());
    let (nb, na) = (
        device.validity().not_before(),
        device.validity().not_after(),
    );
    verify_client(&[root], device.der(), &[issuing], &[], nb).unwrap();
    verify_client(&[root], device.der(), &[issuing], &[], na).unwrap();
    assert!(matches!(
        cert_error(
            verify_client(&[root], device.der(), &[issuing], &[], plus(na, SECOND)).unwrap_err()
        ),
        CertificateError::Expired | CertificateError::ExpiredContext { .. }
    ));
    assert!(matches!(
        cert_error(
            verify_client(&[root], device.der(), &[issuing], &[], plus(nb, -SECOND)).unwrap_err()
        ),
        CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. }
    ));
}

#[test]
fn times_are_rounded_down_to_whole_seconds() {
    let pki = Pki::new();
    let v = Validity::new(plus(now(), 1_500_000), plus(now(), DAY + 999_999)).unwrap();
    let cert = LeafCertificate::server(&pki.signer, &pki.issuing, &pki.server_key, &dns(&["a"]), v)
        .unwrap();
    assert_eq!(
        (cert.validity().not_before(), cert.validity().not_after()),
        (plus(now(), SECOND), plus(now(), DAY))
    );
    assert_eq!(
        summary(cert.der()).not_before,
        now().unix_micros() / SECOND + 1
    );
    assert_eq!(
        x509_time(Timestamp::from_unix_micros(-1).unwrap())
            .unwrap()
            .1
            .unix_micros(),
        -SECOND
    );
}

#[test]
fn serials_are_fresh_and_sixteen_bytes() {
    let pki = Pki::new();
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..32 {
        let c = pki.device();
        assert_eq!((c.serial().len(), c.serial()[0] & 0xc0), (16, 0x40));
        assert!(seen.insert(c.serial().to_vec()));
    }
}

// ---------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------

#[test]
fn a_child_never_outlives_its_issuer() {
    let pki = Pki::new();
    let srv =
        |v| LeafCertificate::server(&pki.signer, &pki.issuing, &pki.server_key, &dns(&["a"]), v);
    srv(Validity::new(now(), pki.issuing.validity().not_after()).unwrap()).unwrap();
    assert_eq!(
        srv(Validity::new(now(), plus(pki.issuing.validity().not_after(), SECOND)).unwrap()),
        Err(IssueError::OutlivesIssuer)
    );
    assert_eq!(
        srv(Validity::new(plus(pki.issuing.validity().not_before(), -SECOND), now()).unwrap()),
        Err(IssueError::OutlivesIssuer)
    );
    let key = leaf_key(&mut Pki::new().signer);
    assert_eq!(
        CaCertificate::issuing_ca(&pki.signer, &pki.root, &key, "x", window(0, 4000)),
        Err(IssueError::OutlivesIssuer)
    );
}

#[test]
fn device_lifetime_is_capped() {
    let pki = Pki::new();
    let issue = |v| {
        LeafCertificate::device(
            &pki.signer,
            &pki.issuing,
            &pki.device_key,
            device_id(),
            tenant_id(),
            v,
        )
    };
    issue(window(0, MAX_DEVICE_LIFETIME_DAYS)).unwrap();
    assert_eq!(
        issue(Validity::new(now(), plus(now(), MAX_DEVICE_LIFETIME_DAYS * DAY + 1)).unwrap()),
        Err(IssueError::LifetimeTooLong)
    );
}

#[test]
fn only_the_right_ca_signs_each_kind() {
    let pki = Pki::new();
    assert_eq!(
        LeafCertificate::device(
            &pki.signer,
            &pki.root,
            &pki.device_key,
            device_id(),
            tenant_id(),
            window(0, 1)
        ),
        Err(IssueError::WrongIssuer {
            expected: KeyPurpose::IssuingCa,
            actual: KeyPurpose::RootCa
        })
    );
    assert_eq!(
        CaCertificate::issuing_ca(
            &pki.signer,
            &pki.issuing,
            &pki.device_key,
            "x",
            window(0, 1)
        ),
        Err(IssueError::WrongIssuer {
            expected: KeyPurpose::RootCa,
            actual: KeyPurpose::IssuingCa
        })
    );
    assert_eq!(
        CaCertificate::self_signed_root(&pki.signer, &pki.issuing.kid(), "x", window(0, 1)),
        Err(IssueError::WrongPurpose {
            expected: KeyPurpose::RootCa,
            actual: Some(KeyPurpose::IssuingCa)
        })
    );
    let other = SoftwareSigner::new();
    assert_eq!(
        LeafCertificate::server(
            &other,
            &pki.issuing,
            &pki.server_key,
            &dns(&["a"]),
            window(0, 1)
        ),
        Err(IssueError::WrongPurpose {
            expected: KeyPurpose::IssuingCa,
            actual: None
        })
    );
    assert_eq!(
        revocation_list(&other, &pki.root, 1, now(), plus(now(), DAY), &[]),
        Err(IssueError::WrongPurpose {
            expected: KeyPurpose::RootCa,
            actual: None
        })
    );
    assert_eq!(
        LeafCertificate::server(
            &pki.signer,
            &pki.issuing,
            pki.issuing.public_key(),
            &dns(&["a"]),
            window(0, 1)
        ),
        Err(IssueError::SameKey)
    );
    assert_eq!(
        CaCertificate::issuing_ca(
            &pki.signer,
            &pki.root,
            pki.root.public_key(),
            "x",
            window(0, 1)
        ),
        Err(IssueError::SameKey)
    );
}

#[test]
fn bad_names_and_keys_are_refused() {
    let mut pki = Pki::new();
    let root_kid = pki.root.kid();
    for bad in ["", "   ", "tab\there", &"x".repeat(MAX_NAME_LEN + 1)] {
        assert_eq!(
            CaCertificate::self_signed_root(&pki.signer, &root_kid, bad, window(0, 1)),
            Err(IssueError::BadName),
            "{bad:?}"
        );
    }
    CaCertificate::self_signed_root(
        &pki.signer,
        &root_kid,
        &"é".repeat(MAX_NAME_LEN),
        window(0, 1),
    )
    .unwrap();

    let many: Vec<DnsName> = (0..=MAX_DNS_NAMES)
        .map(|i| format!("h{i}").parse().unwrap())
        .collect();
    assert_eq!(
        LeafCertificate::server(
            &pki.signer,
            &pki.issuing,
            &pki.server_key,
            &[],
            window(0, 1)
        ),
        Err(IssueError::NoNames)
    );
    assert_eq!(
        LeafCertificate::server(
            &pki.signer,
            &pki.issuing,
            &pki.server_key,
            &many,
            window(0, 1)
        ),
        Err(IssueError::TooManyNames)
    );
    LeafCertificate::server(
        &pki.signer,
        &pki.issuing,
        &pki.server_key,
        &many[..MAX_DNS_NAMES],
        window(0, 1),
    )
    .unwrap();
    assert_eq!(
        LeafCertificate::relay(
            &pki.signer,
            &pki.issuing,
            &pki.relay_key,
            device_id(),
            tenant_id(),
            &[],
            window(0, 1)
        ),
        Err(IssueError::NoNames)
    );

    let ed_kid = pki
        .signer
        .generate(KeyPurpose::PolicySigning, SignatureAlgorithm::Ed25519)
        .unwrap();
    let ed = pki.signer.public_key(&ed_kid).unwrap();
    assert_eq!(
        LeafCertificate::server(&pki.signer, &pki.issuing, &ed, &dns(&["a"]), window(0, 1)),
        Err(IssueError::UnsupportedSubjectKey)
    );
    assert_eq!(
        CaCertificate::issuing_ca(&pki.signer, &pki.root, &ed, "x", window(0, 1)),
        Err(IssueError::UnsupportedSubjectKey)
    );
}

#[test]
fn signer_refuses_x509_for_other_purposes_and_non_der() {
    let pki = Pki::new();
    let mut s = SoftwareSigner::new();
    let pol = s.generate(KeyPurpose::PolicySigning, P384).unwrap();
    assert_eq!(
        s.sign_x509(&pol, &[0x30, 0x00]),
        Err(SignerError::NotACertificateKey(KeyPurpose::PolicySigning))
    );
    for domain in crate::pki::Domain::ALL {
        assert_eq!(
            pki.signer.sign_x509(&pki.root.kid(), domain.prefix()),
            Err(SignerError::NotX509)
        );
    }
    assert_eq!(
        pki.signer.sign_x509(&pki.root.kid(), &[]),
        Err(SignerError::NotX509)
    );
    let unknown = Kid::from_bytes([7; 16]);
    assert_eq!(
        pki.signer.sign_x509(&unknown, &[0x30, 0x00]),
        Err(SignerError::UnknownKey(unknown))
    );
    let sig = pki
        .signer
        .sign_x509(&pki.root.kid(), &[0x30, 0x00])
        .unwrap();
    assert!(crypto::verify_p384_der(
        pki.root.public_key().raw(),
        &[0x30, 0x00],
        &sig
    ));
    assert!(!crypto::verify_p384_der(
        pki.root.public_key().raw(),
        &[0x30, 0x01],
        &sig
    ));
    assert!(
        IssueError::Signer(SignerError::NotX509)
            .to_string()
            .contains("not a DER X.509")
    );
}

#[test]
fn signer_failure_is_reported_not_hidden() {
    struct Broken(SoftwareSigner);
    impl Signer for Broken {
        fn public_key(&self, kid: &Kid) -> Option<PublicKey> {
            self.0.public_key(kid)
        }
        fn purpose(&self, kid: &Kid) -> Option<KeyPurpose> {
            self.0.purpose(kid)
        }
        fn sign(
            &self,
            kid: &Kid,
            d: crate::pki::Domain,
            p: &[u8],
        ) -> Result<crate::pki::Signature, SignerError> {
            self.0.sign(kid, d, p)
        }
        fn sign_x509(&self, _: &Kid, _: &[u8]) -> Result<Vec<u8>, SignerError> {
            Err(SignerError::Failed("hsm offline"))
        }
    }
    let mut s = SoftwareSigner::new();
    let kid = s.generate(KeyPurpose::RootCa, P384).unwrap();
    assert_eq!(
        CaCertificate::self_signed_root(&Broken(s), &kid, "r", window(0, 1)),
        Err(IssueError::Signer(SignerError::Failed("hsm offline")))
    );
}

// ---------------------------------------------------------------------------
// Revocation
// ---------------------------------------------------------------------------

#[test]
fn revoked_intermediate_is_refused() {
    let pki = Pki::new();
    let (device, root, issuing) = (pki.device(), pki.root.der(), pki.issuing.der());
    let root_crl = pki.crl(&pki.root, 1, 7, &[]);
    let issuing_crl = pki.crl(&pki.issuing, 1, 1, &[]);
    verify_client(
        &[root],
        device.der(),
        &[issuing],
        &[root_crl, issuing_crl.clone()],
        plus(now(), SECOND),
    )
    .unwrap();

    let revoked_ca = pki.crl(
        &pki.root,
        2,
        7,
        &[Revoked {
            serial: pki.issuing.serial().to_vec(),
            revoked_at: now(),
            reason: Some(RevocationReason::CaCompromise),
        }],
    );
    let crls = [revoked_ca, issuing_crl];
    for leaf in [device.der(), pki.relay().der()] {
        assert_eq!(
            cert_error(
                verify_client(&[root], leaf, &[issuing], &crls, plus(now(), SECOND)).unwrap_err()
            ),
            CertificateError::Revoked
        );
    }
}

#[test]
fn revoked_leaf_is_refused_and_others_pass() {
    let pki = Pki::new();
    let (revoked, other) = (pki.device(), pki.device());
    let root_crl = pki.crl(&pki.root, 1, 1, &[]);
    let rev = |serial: Vec<u8>, reason| Revoked {
        serial,
        revoked_at: now(),
        reason,
    };
    let issuing_crl = pki.crl(
        &pki.issuing,
        7,
        1,
        &[
            rev(
                revoked.serial().to_vec(),
                Some(RevocationReason::KeyCompromise),
            ),
            rev(vec![1], Some(RevocationReason::Superseded)),
            rev(vec![2], Some(RevocationReason::CessationOfOperation)),
            rev(vec![3], Some(RevocationReason::CaCompromise)),
            rev(vec![4], None),
        ],
    );
    let crls = [root_crl, issuing_crl];
    let (root, issuing) = (pki.root.der(), pki.issuing.der());
    assert_eq!(
        cert_error(
            verify_client(
                &[root],
                revoked.der(),
                &[issuing],
                &crls,
                plus(now(), SECOND)
            )
            .unwrap_err()
        ),
        CertificateError::Revoked
    );
    verify_client(&[root], other.der(), &[issuing], &crls, plus(now(), SECOND)).unwrap();
}

#[test]
fn revocation_list_is_signed_by_its_issuer() {
    let (pki, foreign) = (Pki::new(), Pki::new());
    let forged = foreign.crl(&foreign.issuing, 1, 1, &[]);
    let root_crl = pki.crl(&pki.root, 1, 1, &[]);
    let e = verify_client(
        &[pki.root.der()],
        pki.device().der(),
        &[pki.issuing.der()],
        &[root_crl.clone(), forged],
        plus(now(), SECOND),
    )
    .unwrap_err();
    assert!(matches!(e, TlsError::InvalidCertRevocationList(_)), "{e:?}");
    let e = verify_client(
        &[pki.root.der()],
        pki.device().der(),
        &[pki.issuing.der()],
        &[root_crl],
        plus(now(), SECOND),
    )
    .unwrap_err();
    assert_eq!(cert_error(e), CertificateError::UnknownRevocationStatus);
}

#[test]
fn expired_revocation_list_fails_closed() {
    let pki = Pki::new();
    let crls = [
        pki.crl(&pki.root, 1, 1, &[]),
        pki.crl(&pki.issuing, 1, 1, &[]),
    ];
    let e = verify_client(
        &[pki.root.der()],
        pki.device().der(),
        &[pki.issuing.der()],
        &crls,
        plus(now(), 2 * DAY),
    )
    .unwrap_err();
    assert!(matches!(
        cert_error(e),
        CertificateError::ExpiredRevocationList
            | CertificateError::ExpiredRevocationListContext { .. }
    ));
}

#[test]
fn revocation_list_inputs_are_checked() {
    let pki = Pki::new();
    let list = |this, next, revoked: &[Revoked]| {
        revocation_list(&pki.signer, &pki.issuing, 1, this, next, revoked)
    };
    for (this, next) in [
        (now(), now()),
        (now(), plus(now(), SECOND - 1)),
        (plus(pki.issuing.validity().not_before(), -SECOND), now()),
        (now(), plus(pki.issuing.validity().not_after(), SECOND)),
    ] {
        assert_eq!(list(this, next, &[]), Err(IssueError::BadCrlWindow));
    }
    for serial in [vec![], vec![1; 21]] {
        assert_eq!(
            list(
                now(),
                plus(now(), DAY),
                &[Revoked {
                    serial,
                    revoked_at: now(),
                    reason: None
                }]
            ),
            Err(IssueError::BadSerial)
        );
    }
    list(
        now(),
        plus(now(), DAY),
        &[Revoked {
            serial: vec![0xff; 20],
            revoked_at: now(),
            reason: None,
        }],
    )
    .unwrap();
}

// ---------------------------------------------------------------------------
// Root rotation & encodings
// ---------------------------------------------------------------------------

#[test]
fn cross_signed_root_bridges_old_and_new_hierarchies() {
    let mut old = Pki::new();
    let old_device = old.device();
    let mut signer = std::mem::take(&mut old.signer);
    let new_root_kid = signer.generate(KeyPurpose::RootCa, P384).unwrap();
    let new_root = CaCertificate::self_signed_root(
        &signer,
        &new_root_kid,
        "Palisade Test Root 2",
        window(-1, 7300),
    )
    .unwrap();
    let new_issuing_kid = signer.generate(KeyPurpose::IssuingCa, P384).unwrap();
    let new_issuing_key = signer.public_key(&new_issuing_kid).unwrap();
    let new_issuing = CaCertificate::issuing_ca(
        &signer,
        &new_root,
        &new_issuing_key,
        "Palisade Test Issuing CA 2",
        window(-1, 1000),
    )
    .unwrap();
    let device = LeafCertificate::device(
        &signer,
        &new_issuing,
        &old.device_key,
        device_id(),
        tenant_id(),
        window(0, 30),
    )
    .unwrap();
    let cross =
        CaCertificate::cross_signed(&signer, &old.root, &new_root, window(-1, 3000)).unwrap();

    assert_eq!(
        (cross.purpose(), cross.kid(), cross.name()),
        (KeyPurpose::RootCa, new_root.kid(), new_root.name())
    );
    let c = summary(cross.der());
    assert_eq!(c.subject.der, summary(new_root.der()).subject.der);
    assert_eq!(c.issuer.der, summary(old.root.der()).subject.der);
    assert_eq!(c.subject_key_id, summary(new_root.der()).subject_key_id);
    assert_eq!(c.basic_constraints.unwrap().path_len, Some(1));

    let at = plus(now(), SECOND);
    verify_client(
        &[new_root.der()],
        device.der(),
        &[new_issuing.der()],
        &[],
        at,
    )
    .unwrap();
    assert_eq!(
        cert_error(
            verify_client(
                &[old.root.der()],
                device.der(),
                &[new_issuing.der()],
                &[],
                at
            )
            .unwrap_err()
        ),
        CertificateError::UnknownIssuer
    );
    verify_client(
        &[old.root.der()],
        device.der(),
        &[new_issuing.der(), cross.der()],
        &[],
        at,
    )
    .unwrap();
    verify_client(
        &[old.root.der()],
        old_device.der(),
        &[old.issuing.der()],
        &[],
        at,
    )
    .unwrap();

    assert_eq!(
        CaCertificate::cross_signed(&signer, &old.root, &old.root, window(0, 1)),
        Err(IssueError::SameKey)
    );
    let wrong = Err(IssueError::WrongIssuer {
        expected: KeyPurpose::RootCa,
        actual: KeyPurpose::IssuingCa,
    });
    assert_eq!(
        CaCertificate::cross_signed(&signer, &old.issuing, &new_root, window(0, 1)),
        wrong
    );
    assert_eq!(
        CaCertificate::cross_signed(&signer, &old.root, &new_issuing, window(0, 1)),
        wrong
    );
}

#[test]
fn ecdsa_signatures_are_minimal_der() {
    let mut fixed = [0u8; 96];
    (fixed[0], fixed[47], fixed[94], fixed[95]) = (0x80, 1, 0x01, 0x02);
    let der = crypto::ecdsa_fixed_to_der(&fixed);
    assert_eq!(
        (&der[..6], &der[der.len() - 4..]),
        (
            &[0x30, 49 + 2 + 4, 0x02, 49, 0x00, 0x80][..],
            &[0x02, 2, 0x01, 0x02][..]
        )
    );
    assert_eq!(
        crypto::ecdsa_fixed_to_der(&[0u8; 96]),
        [0x30, 6, 0x02, 1, 0x00, 0x02, 1, 0x00]
    );
}

#[test]
fn errors_and_debug_name_no_key_material() {
    let pki = Pki::new();
    let debug = format!("{:?} {:?}", pki.root, pki.device());
    assert!(
        debug.contains("root-ca") && debug.contains("Device"),
        "{debug}"
    );
    for e in [
        IssueError::WrongPurpose {
            expected: KeyPurpose::RootCa,
            actual: None,
        },
        IssueError::WrongPurpose {
            expected: KeyPurpose::RootCa,
            actual: Some(KeyPurpose::IssuingCa),
        },
        IssueError::WrongIssuer {
            expected: KeyPurpose::RootCa,
            actual: KeyPurpose::IssuingCa,
        },
        IssueError::SameKey,
        IssueError::UnsupportedSubjectKey,
        IssueError::BadName,
        IssueError::NoNames,
        IssueError::TooManyNames,
        IssueError::OutlivesIssuer,
        IssueError::LifetimeTooLong,
        IssueError::BadCrlWindow,
        IssueError::BadSerial,
        IssueError::TimeOutOfRange,
        IssueError::Signer(SignerError::NotACertificateKey(KeyPurpose::Escrow)),
        IssueError::Encoding,
        IssueError::InvalidCertificate("bad cert"),
    ] {
        assert!(!e.to_string().is_empty());
    }
    assert!(
        SignerError::NotACertificateKey(KeyPurpose::Escrow)
            .to_string()
            .contains("escrow")
    );
}

#[test]
fn ca_certificate_from_der_round_trips_and_rejects_leaves() {
    let pki = Pki::new();
    assert_eq!(
        CaCertificate::from_der(pki.root.der(), KeyPurpose::RootCa).unwrap(),
        pki.root
    );
    assert_eq!(
        CaCertificate::from_der(pki.issuing.der(), KeyPurpose::IssuingCa).unwrap(),
        pki.issuing
    );
    let leaf = pki.device();
    for (der, purpose) in [
        (leaf.der(), KeyPurpose::IssuingCa),
        (pki.root.der(), KeyPurpose::PolicySigning),
        (&b"not a certificate"[..], KeyPurpose::RootCa),
    ] {
        assert!(matches!(
            CaCertificate::from_der(der, purpose),
            Err(IssueError::InvalidCertificate(_))
        ));
    }
}
