//! The agent's TLS client (#223): server authentication by pin (or pinned + OS
//! roots when `transport.trust = "pinned+os"`), crypto profile enforcement
//! (`default` | `asd-strict`), and the device key as the client identity.
//!
//! By default (`transport.trust = "pinned"`), the agent does not trust the OS
//! root store. A server chain is accepted only if it verifies under the WebPKI
//! rules (hostname always checked, validity, key usage) to a root whose
//! `SubjectPublicKeyInfo` SHA-256 is one of the agent's pins:
//!
//! - before enrolment, the CA pin it was installed with
//!   (`PALISADE_CA_PIN=sha256/<hex>`);
//! - afterwards, the server pins of its current trust set.
//!
//! When `transport.trust = "pinned+os"` is configured, pinned roots are tried
//! first; if no pin matches, the chain is verified against the OS root store
//! with full WebPKI hostname and validity verification.
//!
//! Protocol versions, cipher suites and key exchange groups follow
//! [`CryptoProfile`]:
//! - `default`: TLS 1.3 and 1.2, AES-GCM only, X25519 / P-256 / P-384.
//! - `asd-strict`: TLS 1.3 and 1.2, AES-256-GCM with SHA-384 only, P-384 only.
//!
//! The client certificate is signed via `DeviceKey`, so the private
//! key stays inside either [`LeafKey`] (software) or the TPM 2.0 CNG KSP
//! ([`super::key_provider::HardwareDeviceKey`]).

#![forbid(unsafe_code)]

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use palisade_proto::events::Sha256Hex;
use palisade_proto::pki::leaf_key::LeafKey;
use palisade_proto::pki::spki_sha256;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, ring};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureAlgorithm,
    SignatureScheme,
};
use serde::{Deserialize, Serialize};

use super::key_provider::DeviceKey;

/// Cipher suite and key exchange policy (`crypto.profile`, #223).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CryptoProfile {
    /// AES-GCM suites only; X25519, P-256 and P-384 key exchange.
    #[default]
    Default,
    /// AES-256-GCM with SHA-384 only; P-384 key exchange only.
    AsdStrict,
}

impl CryptoProfile {
    /// Configuration string representation (`default` or `asd-strict`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::AsdStrict => "asd-strict",
        }
    }
}

impl fmt::Display for CryptoProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CryptoProfile {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "default" => Ok(Self::Default),
            "asd-strict" => Ok(Self::AsdStrict),
            _ => Err("crypto.profile: expected `default` or `asd-strict`".to_owned()),
        }
    }
}

/// Server certificate trust verification mode (`transport.trust`, #223).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
pub enum TrustMode {
    /// Accept only chains terminating in a pinned root CA SPKI SHA-256.
    #[default]
    #[serde(rename = "pinned")]
    Pinned,
    /// Prefer pinned root CAs, falling back to the OS root certificate store
    /// with full WebPKI hostname and validity verification.
    #[serde(rename = "pinned+os")]
    PinnedPlusOs,
}

impl TrustMode {
    /// Configuration string representation (`pinned` or `pinned+os`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pinned => "pinned",
            Self::PinnedPlusOs => "pinned+os",
        }
    }
}

impl fmt::Display for TrustMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TrustMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "pinned" => Ok(Self::Pinned),
            "pinned+os" => Ok(Self::PinnedPlusOs),
            _ => Err("transport.trust: expected `pinned` or `pinned+os`".to_owned()),
        }
    }
}

/// TLS client options controlling cryptographic profile and server trust mode.
#[derive(Clone, Debug, Default)]
pub struct TlsOptions {
    /// Cipher suite and key exchange profile (`default` or `asd-strict`).
    pub crypto_profile: CryptoProfile,
    /// Server certificate trust mode (`pinned` or `pinned+os`).
    pub trust_mode: TrustMode,
    /// Optional explicit OS root store override (used by tests; when `None` in
    /// [`TrustMode::PinnedPlusOs`], loads native OS certificates).
    pub os_roots: Option<Arc<RootCertStore>>,
}

/// The restricted provider for [`CryptoProfile::Default`] (#223).
#[must_use]
pub fn provider() -> CryptoProvider {
    provider_for(CryptoProfile::Default)
}

/// The full `ring` provider, before any profile restricts it.
///
/// rustls 0.23.48 deprecates `ring::default_provider` because `ring` has no
/// post-quantum key exchange. ADR 0008 keeps `ring` as the provider, and every
/// profile names its key exchange groups explicitly, so the deprecation does
/// not change what Palisade negotiates. Adding a post-quantum group needs a
/// superseding ADR. This is the only call to the deprecated function in the
/// agent; its tests use it too.
#[expect(
    deprecated,
    reason = "ADR 0008 keeps ring; key exchange groups are an explicit allowlist"
)]
#[must_use]
pub fn ring_provider() -> CryptoProvider {
    ring::default_provider()
}

/// The restricted `ring` TLS provider for `profile` (#223).
#[must_use]
pub fn provider_for(profile: CryptoProfile) -> CryptoProvider {
    use ring::cipher_suite as cs;
    use ring::kx_group as kx;
    match profile {
        CryptoProfile::Default => CryptoProvider {
            cipher_suites: vec![
                cs::TLS13_AES_256_GCM_SHA384,
                cs::TLS13_AES_128_GCM_SHA256,
                cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            ],
            kx_groups: vec![kx::X25519, kx::SECP256R1, kx::SECP384R1],
            ..ring_provider()
        },
        CryptoProfile::AsdStrict => CryptoProvider {
            cipher_suites: vec![
                cs::TLS13_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            ],
            kx_groups: vec![kx::SECP384R1],
            ..ring_provider()
        },
    }
}

/// Loads the operating system's trusted root certificates into a [`RootCertStore`].
fn load_os_roots() -> Arc<RootCertStore> {
    let mut store = RootCertStore::empty();
    let loaded = rustls_native_certs::load_native_certs();
    for cert in loaded.certs {
        let _ = store.add(cert);
    }
    Arc::new(store)
}

/// The marker [`PinnedVerifier`] puts in its error, so the transport can
/// tell a pin mismatch from other TLS failures.
pub const PIN_MISMATCH: &str = "transport.pin_mismatch";

/// Verifies a server chain against pinned root keys (and optionally OS roots
/// under [`TrustMode::PinnedPlusOs`]).
#[derive(Debug)]
pub struct PinnedVerifier {
    pins: Pins,
    provider: Arc<CryptoProvider>,
    trust_mode: TrustMode,
    os_roots: Option<Arc<RootCertStore>>,
}

#[derive(Debug)]
enum Pins {
    Install(Vec<Sha256Hex>),
    Enrolled(crate::policy_cache::SharedTrust),
}

impl PinnedVerifier {
    /// A verifier that accepts roots whose key hash is in `pins` (`pinned` mode,
    /// `default` crypto profile).
    #[must_use]
    pub fn new(pins: Vec<Sha256Hex>) -> Self {
        Self::with_options(pins, &TlsOptions::default())
    }

    /// A verifier configured with `pins` and `options`.
    #[must_use]
    pub fn with_options(pins: Vec<Sha256Hex>, options: &TlsOptions) -> Self {
        let os_roots = match options.trust_mode {
            TrustMode::Pinned => None,
            TrustMode::PinnedPlusOs => Some(options.os_roots.clone().unwrap_or_else(load_os_roots)),
        };
        Self {
            pins: Pins::Install(pins),
            provider: Arc::new(provider_for(options.crypto_profile)),
            trust_mode: options.trust_mode,
            os_roots,
        }
    }

    fn verify_with_os_roots(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let Some(os_roots) = &self.os_roots else {
            return Err(TlsError::General(PIN_MISMATCH.to_owned()));
        };
        if os_roots.is_empty() {
            return Err(TlsError::General(PIN_MISMATCH.to_owned()));
        }
        let inner = WebPkiServerVerifier::builder_with_provider(
            Arc::clone(os_roots),
            self.provider.clone(),
        )
        .build()
        .map_err(|e| TlsError::General(e.to_string()))?;
        inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        // The pinned root: the last certificate the server sent whose key is
        // pinned. Self-signed or not, WebPKI checks the chain up to it.
        let current = match &self.pins {
            Pins::Install(_) => None,
            Pins::Enrolled(trust) => Some(trust.load()),
        };
        let root = intermediates.iter().rev().find(|c| {
            spki_of(c).is_some_and(|spki| {
                let pin = spki_sha256(&spki);
                match (&self.pins, &current) {
                    (Pins::Install(pins), _) => pins.contains(&pin),
                    (_, Some(set)) => set.server_pins().any(|value| *value == pin),
                    _ => false,
                }
            })
        });
        let Some(root) = root else {
            return match self.trust_mode {
                TrustMode::Pinned => Err(TlsError::General(PIN_MISMATCH.to_owned())),
                TrustMode::PinnedPlusOs => self.verify_with_os_roots(
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                    now,
                ),
            };
        };
        let mut roots = RootCertStore::empty();
        roots
            .add(root.clone().into_owned())
            .map_err(|_| TlsError::General(PIN_MISMATCH.to_owned()))?;
        let inner =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
                .build()
                .map_err(|e| TlsError::General(e.to_string()))?;
        let rest: Vec<CertificateDer<'_>> = intermediates
            .iter()
            .filter(|c| c.as_ref() != root.as_ref())
            .cloned()
            .collect();
        inner.verify_server_cert(end_entity, &rest, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A certificate's DER `SubjectPublicKeyInfo`, through WebPKI's parser.
fn spki_of(cert: &CertificateDer<'_>) -> Option<Vec<u8>> {
    // `ParsedCertificate` parses as an end entity, which reads any
    // certificate's key without judging its use.
    ParsedCertificate::try_from(cert)
        .ok()
        .map(|p| p.subject_public_key_info().as_ref().to_vec())
}

/// The device key as a `rustls` signing key: ECDSA P-384 with SHA-384, backed
/// by either a software [`LeafKey`] or a hardware TPM 2.0 CNG KSP key.
pub struct DeviceSigningKey(pub Arc<dyn DeviceKey>);

impl fmt::Debug for DeviceSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceSigningKey({:?})", self.0)
    }
}

impl SigningKey for DeviceSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ECDSA_NISTP384_SHA384)
            .then(|| Box::new(TlsDeviceSigner(self.0.clone())) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(
            self.0.public_key().spki_der(),
        ))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

struct TlsDeviceSigner(Arc<dyn DeviceKey>);

impl fmt::Debug for TlsDeviceSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TlsDeviceSigner")
    }
}

impl Signer for TlsDeviceSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, TlsError> {
        self.0
            .sign_tls(message)
            .map_err(|e| TlsError::General(e.to_string()))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP384_SHA384
    }
}

/// Hot-swappable client certificate and signing key for mTLS (#223, #224).
///
/// Rotating the device certificate via [`Self::update`] or
/// [`Self::update_device`] immediately takes effect on all subsequent TLS
/// handshakes made by any [`super::transport::Client`] sharing the same
/// [`ClientConfig`].
#[derive(Clone, Debug)]
pub struct SharedClientIdentity(Arc<ArcSwap<CertifiedKey>>);

impl SharedClientIdentity {
    /// Creates a shared identity from `chain` (DER, leaf first) and a software
    /// [`LeafKey`].
    #[must_use]
    pub fn new(chain: Vec<Vec<u8>>, key: Arc<LeafKey>) -> Self {
        Self::new_device(chain, key)
    }

    /// Creates a shared identity from `chain` (DER, leaf first) and any
    /// [`DeviceKey`] (software or hardware TPM 2.0).
    #[must_use]
    pub fn new_device(chain: Vec<Vec<u8>>, key: Arc<dyn DeviceKey>) -> Self {
        let certified = CertifiedKey::new(
            chain.into_iter().map(CertificateDer::from).collect(),
            Arc::new(DeviceSigningKey(key)),
        );
        Self(Arc::new(ArcSwap::from_pointee(certified)))
    }

    /// Replaces the client certificate chain and software signing key atomically.
    pub fn update(&self, chain: Vec<Vec<u8>>, key: Arc<LeafKey>) {
        self.update_device(chain, key);
    }

    /// Replaces the client certificate chain and device signing key atomically.
    pub fn update_device(&self, chain: Vec<Vec<u8>>, key: Arc<dyn DeviceKey>) {
        let certified = CertifiedKey::new(
            chain.into_iter().map(CertificateDer::from).collect(),
            Arc::new(DeviceSigningKey(key)),
        );
        self.0.store(Arc::new(certified));
    }
}

/// A client configuration: `pins` authenticate the server, and `identity`
/// (the device chain and key), when given, authenticates the client.
///
/// # Errors
///
/// A message if `rustls` refuses the protocol versions.
pub fn client_config(
    pins: Vec<Sha256Hex>,
    identity: Option<(Vec<Vec<u8>>, Arc<LeafKey>)>,
) -> Result<Arc<ClientConfig>, String> {
    let shared = identity.map(|(chain, key)| SharedClientIdentity::new(chain, key));
    client_config_with_shared_identity(pins, shared)
}

/// As [`client_config`], applying [`TlsOptions`] (`crypto.profile` and
/// `transport.trust`, #223).
///
/// # Errors
///
/// A message if `rustls` refuses the protocol versions.
pub fn client_config_with_options(
    pins: Vec<Sha256Hex>,
    identity: Option<SharedClientIdentity>,
    options: &TlsOptions,
) -> Result<Arc<ClientConfig>, String> {
    build_config(
        PinnedVerifier::with_options(pins, options),
        identity,
        options.crypto_profile,
    )
}

/// As [`client_config`], accepting a [`SharedClientIdentity`] so certificate
/// renewal can swap the client certificate in place without rebuilding the
/// TLS configuration (#223, #224).
///
/// # Errors
///
/// A message if `rustls` refuses the protocol versions.
pub fn client_config_with_shared_identity(
    pins: Vec<Sha256Hex>,
    identity: Option<SharedClientIdentity>,
) -> Result<Arc<ClientConfig>, String> {
    client_config_with_options(pins, identity, &TlsOptions::default())
}

pub(super) fn enrolled_config_with_options(
    trust: crate::policy_cache::SharedTrust,
    identity: SharedClientIdentity,
    options: &TlsOptions,
) -> Result<Arc<ClientConfig>, String> {
    let os_roots = match options.trust_mode {
        TrustMode::Pinned => None,
        TrustMode::PinnedPlusOs => Some(options.os_roots.clone().unwrap_or_else(load_os_roots)),
    };
    build_config(
        PinnedVerifier {
            pins: Pins::Enrolled(trust),
            provider: Arc::new(provider_for(options.crypto_profile)),
            trust_mode: options.trust_mode,
            os_roots,
        },
        Some(identity),
        options.crypto_profile,
    )
}

fn build_config(
    verifier: PinnedVerifier,
    identity: Option<SharedClientIdentity>,
    profile: CryptoProfile,
) -> Result<Arc<ClientConfig>, String> {
    let enrolled = matches!(verifier.pins, Pins::Enrolled(_));
    let provider = Arc::new(provider_for(profile));
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier));
    let mut config = match identity {
        None => builder.with_no_client_auth(),
        Some(shared) => builder.with_client_cert_resolver(Arc::new(Resolver(shared.0))),
    };
    if enrolled {
        // A resumed TLS session can skip verification after a signed pin removal
        // or client certificate rotation. Each new connection uses current trust.
        config.resumption = rustls::client::Resumption::disabled();
    }
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct Resolver(Arc<ArcSwap<CertifiedKey>>);

impl rustls::client::ResolvesClientCert for Resolver {
    fn resolve(&self, _: &[&[u8]], schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        schemes
            .contains(&SignatureScheme::ECDSA_NISTP384_SHA384)
            .then(|| self.0.load_full())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    #[test]
    fn asd_strict_restricts_to_aes256_sha384_and_p384_only() {
        let strict = provider_for(CryptoProfile::AsdStrict);
        assert_eq!(strict.kx_groups.len(), 1);
        assert_eq!(strict.kx_groups[0].name(), NamedGroup::secp384r1);
        assert!(!strict.cipher_suites.is_empty());
        for suite in &strict.cipher_suites {
            let name = format!("{:?}", suite.suite());
            assert!(
                name.contains("AES_256_GCM_SHA384"),
                "non-ASD-strict suite allowed: {name}"
            );
        }
    }

    #[test]
    fn default_profile_allows_aes_gcm_only_and_parses_strings() {
        let default = provider_for(CryptoProfile::Default);
        for suite in &default.cipher_suites {
            let name = format!("{:?}", suite.suite());
            assert!(
                name.contains("AES_") && name.contains("GCM"),
                "bad suite {name}"
            );
        }
        assert_eq!(
            "default".parse::<CryptoProfile>().unwrap(),
            CryptoProfile::Default
        );
        assert_eq!(
            "asd-strict".parse::<CryptoProfile>().unwrap(),
            CryptoProfile::AsdStrict
        );
        assert!("weak".parse::<CryptoProfile>().is_err());

        assert_eq!("pinned".parse::<TrustMode>().unwrap(), TrustMode::Pinned);
        assert_eq!(
            "pinned+os".parse::<TrustMode>().unwrap(),
            TrustMode::PinnedPlusOs
        );
        assert!("os-only".parse::<TrustMode>().is_err());
    }

    #[test]
    fn pinned_plus_os_accepts_os_root_with_hostname_check_and_pinned_rejects() {
        use palisade_proto::events::{DnsName, Timestamp};
        use palisade_proto::pki::issue::{CaCertificate, LeafCertificate};
        use palisade_proto::pki::leaf_key::LeafKey;
        use palisade_proto::pki::{
            Clock as _, KeyPurpose, SignatureAlgorithm, Signer as _, SoftwareSigner, SystemClock,
            Validity,
        };
        use std::str::FromStr as _;

        let now = SystemClock.now();
        let validity = Validity::new(
            Timestamp::from_unix_micros(now.unix_micros() - 86_400 * 1_000_000).unwrap(),
            Timestamp::from_unix_micros(now.unix_micros() + 30 * 86_400 * 1_000_000).unwrap(),
        )
        .unwrap();
        let p384 = SignatureAlgorithm::EcdsaP384Sha384;
        let mut signer = SoftwareSigner::new();
        let root_kid = signer.generate(KeyPurpose::RootCa, p384).unwrap();
        let issuing_kid = signer.generate(KeyPurpose::IssuingCa, p384).unwrap();
        let root =
            CaCertificate::self_signed_root(&signer, &root_kid, "Test OS Root", validity).unwrap();
        let issuing_pub = signer.public_key(&issuing_kid).unwrap();
        let issuing =
            CaCertificate::issuing_ca(&signer, &root, &issuing_pub, "Test OS Issuing", validity)
                .unwrap();
        let (leaf_key, _) = LeafKey::generate().unwrap();
        let leaf = LeafCertificate::server(
            &signer,
            &issuing,
            leaf_key.public_key(),
            &[DnsName::from_str("palisade.example.com").unwrap()],
            validity,
        )
        .unwrap();

        let ee = CertificateDer::from(leaf.der().to_vec());
        let inter = vec![
            CertificateDer::from(issuing.der().to_vec()),
            CertificateDer::from(root.der().to_vec()),
        ];
        let unrelated_pin = Sha256Hex::from_bytes([0xaa; 32]);
        let unix_now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(
            u64::try_from(now.unix_micros() / 1_000_000).unwrap(),
        ));
        let good_name = ServerName::try_from("palisade.example.com").unwrap();
        let bad_name = ServerName::try_from("wrong.example.com").unwrap();

        // 1. Strict `pinned` mode refuses the unpinned OS root with `transport.pin_mismatch`.
        let pinned = PinnedVerifier::with_options(
            vec![unrelated_pin],
            &TlsOptions {
                crypto_profile: CryptoProfile::AsdStrict,
                trust_mode: TrustMode::Pinned,
                os_roots: None,
            },
        );
        let err = pinned
            .verify_server_cert(&ee, &inter, &good_name, &[], unix_now)
            .unwrap_err();
        assert!(err.to_string().contains(PIN_MISMATCH));

        // 2. `pinned+os` accepts the OS root when the hostname matches...
        let mut os_roots = RootCertStore::empty();
        os_roots
            .add(CertificateDer::from(root.der().to_vec()))
            .unwrap();
        let pinned_plus_os = PinnedVerifier::with_options(
            vec![unrelated_pin],
            &TlsOptions {
                crypto_profile: CryptoProfile::AsdStrict,
                trust_mode: TrustMode::PinnedPlusOs,
                os_roots: Some(Arc::new(os_roots)),
            },
        );
        assert!(
            pinned_plus_os
                .verify_server_cert(&ee, &inter, &good_name, &[], unix_now)
                .is_ok(),
            "pinned+os must accept valid chain terminating in an OS root"
        );

        // ...and STILL refuses a mismatched hostname!
        assert!(
            pinned_plus_os
                .verify_server_cert(&ee, &inter, &bad_name, &[], unix_now)
                .is_err(),
            "pinned+os must never relax hostname verification"
        );
    }
}
