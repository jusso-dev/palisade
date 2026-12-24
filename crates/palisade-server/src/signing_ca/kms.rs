//! Key storage abstraction for the internal code-signing CA and signing
//! service (#166).
//!
//! Provides a pluggable [`KeyStore`] trait with three implementations:
//! - [`SoftwareKeyStore`]: in-memory software keys for development and testing
//!   only. Emits a prominent warning banner on construction and in [`KeyStore::warnings`].
//! - [`HsmKeyStore`]: non-exportable hardware security module seam backed by a
//!   pluggable [`HsmDriver`] (including [`SimulatedHsmDriver`] for CI/testing).
//! - [`CloudKmsKeyStore`]: non-exportable cloud key-management seam backed by
//!   a pluggable [`CloudKmsClient`] (including [`MockCloudKmsClient`] for tests).
//!
//! Supported algorithms:
//! - RSA-2048 (compatibility), RSA-3072 (default), RSA-4096 with SHA-256 or SHA-384.
//! - ECDSA P-256 and P-384 for Palisade-only trust, emitting an explicit lint
//!   warning because OS-native code integrity policies require RSA-only keys.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1,
    ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _, RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA384, UnparsedPublicKey,
};
use rsa::traits::PublicKeyParts as _;
use rsa::{BoxedUint, Pkcs1v15Sign};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256, Sha384};
use zeroize::{Zeroize, Zeroizing};

use crate::mgmt::tracked::{Part, Tracked, TrackedGuard, lock_tracked, part, secret_bytes};

/// Prominent warning banner emitted whenever [`SoftwareKeyStore`] is used.
pub const SOFTWARE_KEYSTORE_WARNING_BANNER: &str = "WARNING: SoftwareKeyStore is for development and testing ONLY. \
     Production code-signing CAs must use a non-exportable HSM or Cloud KMS backend.";

/// Lint warning code when ECDSA is chosen for code signing.
pub const WARN_ECDSA_OS_CI_INCOMPATIBLE: &str = "signing.ecdsa_os_ci_incompatible";

/// Lint warning code when the software key backend is active.
pub const WARN_SOFTWARE_KEYSTORE: &str = "signing.software_keystore_dev_only";

/// RFC 8017 §9.2 `DigestInfo` DER prefix for SHA-256.
const SHA256_DIGEST_INFO_PREFIX: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// RFC 8017 §9.2 `DigestInfo` DER prefix for SHA-384.
const SHA384_DIGEST_INFO_PREFIX: [u8; 19] = [
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
    0x00, 0x04, 0x30,
];

/// DER OID bytes for `rsaEncryption` (`1.2.840.113549.1.1.1`).
pub(crate) const OID_RSA_ENCRYPTION: &[u8] =
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// DER OID bytes for `id-ecPublicKey` (`1.2.840.10045.2.1`).
pub(crate) const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// DER OID bytes for `prime256v1` (`1.2.840.10045.3.1.7`).
pub(crate) const OID_CURVE_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// DER OID bytes for `secp384r1` (`1.3.132.0.34`).
pub(crate) const OID_CURVE_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];

/// Key storage backend classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum KeyBackendKind {
    /// In-memory software key storage (development and testing only).
    Software,
    /// PKCS#11 hardware security module (non-exportable private keys).
    Pkcs11Hsm,
    /// Pluggable cloud key-management service (non-exportable private keys).
    CloudKms,
    /// Dedicated signing-host TPM-backed key storage (non-exportable).
    Tpm,
}

impl KeyBackendKind {
    /// Whether this backend permits exporting private keys (only `Software`
    /// allows encrypted offline root export).
    #[must_use]
    pub const fn is_exportable(self) -> bool {
        matches!(self, Self::Software)
    }

    /// Stable string label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Software => "software",
            Self::Pkcs11Hsm => "pkcs11_hsm",
            Self::CloudKms => "cloud_kms",
            Self::Tpm => "tpm",
        }
    }
}

/// Supported asymmetric algorithms for code-signing CA and leaf keys.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SigningKeyAlgorithm {
    /// RSA 2048-bit (compatibility mode).
    #[serde(rename = "rsa_2048", alias = "rsa2048")]
    Rsa2048,
    /// RSA 3072-bit (default recommended strength).
    #[default]
    #[serde(rename = "rsa_3072", alias = "rsa3072")]
    Rsa3072,
    /// RSA 4096-bit.
    #[serde(rename = "rsa_4096", alias = "rsa4096")]
    Rsa4096,
    /// ECDSA over NIST P-256 (Palisade-only trust; incompatible with OS-native CI).
    #[serde(rename = "ecdsa_p256")]
    EcdsaP256,
    /// ECDSA over NIST P-384 (Palisade-only trust; incompatible with OS-native CI).
    #[serde(rename = "ecdsa_p384")]
    EcdsaP384,
}

impl SigningKeyAlgorithm {
    /// Whether this algorithm is RSA (required for OS-native code integrity rules).
    #[must_use]
    pub const fn is_rsa(self) -> bool {
        matches!(self, Self::Rsa2048 | Self::Rsa3072 | Self::Rsa4096)
    }

    /// Whether this algorithm is ECDSA.
    #[must_use]
    pub const fn is_ecdsa(self) -> bool {
        matches!(self, Self::EcdsaP256 | Self::EcdsaP384)
    }

    /// RSA modulus size in bits, if this is an RSA algorithm.
    #[must_use]
    pub const fn rsa_bits(self) -> Option<usize> {
        match self {
            Self::Rsa2048 => Some(2048),
            Self::Rsa3072 => Some(3072),
            Self::Rsa4096 => Some(4096),
            Self::EcdsaP256 | Self::EcdsaP384 => None,
        }
    }

    /// Recommended default digest algorithm for this key algorithm.
    #[must_use]
    pub const fn default_digest(self) -> DigestAlgorithm {
        match self {
            Self::EcdsaP384 => DigestAlgorithm::Sha384,
            Self::Rsa2048 | Self::Rsa3072 | Self::Rsa4096 | Self::EcdsaP256 => {
                DigestAlgorithm::Sha256
            }
        }
    }

    /// Returns an OS-native code integrity compatibility lint warning if this
    /// algorithm is ECDSA.
    #[must_use]
    pub fn os_ci_lint_warning(self) -> Option<KmsWarning> {
        if self.is_ecdsa() {
            Some(KmsWarning {
                code: WARN_ECDSA_OS_CI_INCOMPATIBLE.to_owned(),
                severity: WarningSeverity::Warning,
                message: format!(
                    "Algorithm '{}' is valid for Palisade-only trust but is incompatible with OS-native code integrity policies (which require RSA 2048-4096).",
                    self.as_str()
                ),
            })
        } else {
            None
        }
    }

    /// Stable string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rsa2048 => "rsa_2048",
            Self::Rsa3072 => "rsa_3072",
            Self::Rsa4096 => "rsa_4096",
            Self::EcdsaP256 => "ecdsa_p256",
            Self::EcdsaP384 => "ecdsa_p384",
        }
    }
}

/// Supported digest algorithms for signing and timestamping.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DigestAlgorithm {
    /// SHA-256 (default).
    #[default]
    Sha256,
    /// SHA-384.
    Sha384,
}

impl DigestAlgorithm {
    /// Computes the digest of `data`.
    #[must_use]
    pub fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
        }
    }

    /// Expected digest length in bytes.
    #[must_use]
    pub const fn output_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    /// Dotted OID string for this digest algorithm.
    #[must_use]
    pub const fn oid_str(self) -> &'static str {
        match self {
            Self::Sha256 => "2.16.840.1.101.3.4.2.1",
            Self::Sha384 => "2.16.840.1.101.3.4.2.2",
        }
    }

    /// DER OID value bytes for this digest algorithm.
    #[must_use]
    pub const fn oid_bytes(self) -> &'static [u8] {
        match self {
            Self::Sha256 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
            Self::Sha384 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02],
        }
    }

    /// Stable string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
        }
    }
}

/// Severity of a key-store or algorithm lint warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WarningSeverity {
    /// Informational notice.
    Info,
    /// Security or compatibility warning.
    Warning,
    /// High-severity operational warning.
    Critical,
}

/// Structured warning emitted by a key store or algorithm selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct KmsWarning {
    /// Machine-readable warning code.
    pub code: String,
    /// Severity level.
    pub severity: WarningSeverity,
    /// Human-readable guidance.
    pub message: String,
}

/// Specification for generating a managed key in a [`KeyStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct KeySpec {
    /// Human-readable label for the key.
    pub label: String,
    /// Key algorithm.
    pub algorithm: SigningKeyAlgorithm,
    /// Whether this key is marked exportable (only permitted for offline roots
    /// on [`KeyBackendKind::Software`]).
    pub exportable: bool,
}

/// Public metadata describing a key managed by a [`KeyStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ManagedKeyInfo {
    /// Unique identifier within the key store.
    pub key_id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Human-readable label.
    pub label: String,
    /// Key algorithm.
    pub algorithm: SigningKeyAlgorithm,
    /// Storage backend holding the private key.
    pub backend: KeyBackendKind,
    /// Whether the private key can ever be exported (always `false` for HSM/KMS/TPM).
    pub exportable: bool,
    /// DER-encoded `SubjectPublicKeyInfo`.
    pub spki_der: Vec<u8>,
    /// Lowercase hex SHA-256 of `spki_der`.
    pub spki_sha256: String,
    /// Lint warnings associated with this key's algorithm or backend.
    pub warnings: Vec<KmsWarning>,
}

/// Password-encrypted offline root key export envelope (Argon2id + AES-256-GCM).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EncryptedKeyExport {
    /// Envelope format version.
    pub format_version: u32,
    /// Key identifier.
    pub key_id: String,
    /// Algorithm of the wrapped key.
    pub algorithm: SigningKeyAlgorithm,
    /// KDF algorithm identifier (`argon2id`).
    pub kdf: String,
    /// Base64-encoded 16-byte KDF salt.
    pub salt_b64: String,
    /// AEAD cipher identifier (`aes-256-gcm`).
    pub cipher: String,
    /// Base64-encoded 12-byte AEAD nonce.
    pub nonce_b64: String,
    /// Base64-encoded ciphertext + authentication tag.
    pub ciphertext_b64: String,
    /// SHA-256 of the wrapped key's SPKI DER for integrity binding.
    pub spki_sha256: String,
}

/// Errors returned by [`KeyStore`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KmsError {
    /// The requested key ID was not found.
    KeyNotFound(String),
    /// The backend forbids exporting private keys (HSM / Cloud KMS / TPM).
    NonExportable {
        /// Key ID that could not be exported.
        key_id: String,
        /// Backend refusing export.
        backend: KeyBackendKind,
    },
    /// Digest algorithm is incompatible with the key's curve or parameters.
    IncompatibleDigest {
        /// Key algorithm.
        key_alg: SigningKeyAlgorithm,
        /// Requested digest.
        digest_alg: DigestAlgorithm,
    },
    /// Invalid passphrase or encryption parameters.
    InvalidPassphrase(String),
    /// Cryptographic generation, signing, or verification failure.
    Crypto(String),
    /// External HSM or Cloud KMS backend failure.
    Backend(String),
}

impl fmt::Display for KmsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyNotFound(id) => write!(f, "signing key not found: {id}"),
            Self::NonExportable { key_id, backend } => write!(
                f,
                "private key '{key_id}' is non-exportable on {} backend",
                backend.as_str()
            ),
            Self::IncompatibleDigest {
                key_alg,
                digest_alg,
            } => write!(
                f,
                "digest '{}' is incompatible with key algorithm '{}'",
                digest_alg.as_str(),
                key_alg.as_str()
            ),
            Self::InvalidPassphrase(msg) => write!(f, "invalid export passphrase: {msg}"),
            Self::Crypto(msg) => write!(f, "cryptographic error: {msg}"),
            Self::Backend(msg) => write!(f, "key-store backend error: {msg}"),
        }
    }
}

impl std::error::Error for KmsError {}

/// Pluggable key storage and signing abstraction for the code-signing CA.
pub trait KeyStore: Send + Sync {
    /// Backend kind (`software`, `pkcs11_hsm`, `cloud_kms`, or `tpm`).
    fn backend_kind(&self) -> KeyBackendKind;

    /// Whether this key store ever allows private key export.
    ///
    /// Must return `false` for HSM, Cloud KMS, and TPM implementations.
    fn is_exportable(&self) -> bool {
        self.backend_kind().is_exportable()
    }

    /// Generates a new asymmetric key pair inside the backend.
    fn generate_key(&self, tenant_id: &str, spec: KeySpec) -> Result<ManagedKeyInfo, KmsError>;

    /// Returns public metadata for an existing key.
    fn get_key(&self, key_id: &str) -> Result<ManagedKeyInfo, KmsError>;

    /// Signs `data` with the given key and digest algorithm.
    fn sign(
        &self,
        key_id: &str,
        digest_alg: DigestAlgorithm,
        data: &[u8],
    ) -> Result<Vec<u8>, KmsError>;

    /// Verifies `signature` over `data` using the public key of `key_id`.
    fn verify(
        &self,
        key_id: &str,
        digest_alg: DigestAlgorithm,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, KmsError>;

    /// Exports an encrypted backup of an offline root key.
    ///
    /// Non-exportable backends (HSM/KMS/TPM) always return
    /// [`KmsError::NonExportable`].
    fn export_encrypted_key(
        &self,
        key_id: &str,
        passphrase: &str,
    ) -> Result<EncryptedKeyExport, KmsError>;

    /// Deletes a key from the store (for example, purging an offline root key
    /// from online memory after exporting its encrypted backup).
    fn delete_key(&self, key_id: &str) -> Result<(), KmsError>;

    /// Returns active operational/security warnings for this backend.
    fn warnings(&self) -> Vec<KmsWarning>;

    /// The keys to store with management state (ADR 0023), for a backend that
    /// holds them itself. Nothing for a module or service that does.
    fn parts(&self) -> Vec<Part<'_>> {
        Vec::new()
    }
}

// ============================================================================
// Shared cryptographic key material (internal)
// ============================================================================

/// Adapter exposing `ring::rand::SystemRandom` as a `rand_core::TryCryptoRng`
/// for `rsa` key generation and signing blinding.
struct RingRng(SystemRandom);

impl RingRng {
    fn new() -> Self {
        Self(SystemRandom::new())
    }
}

#[derive(Debug)]
struct RingRngError;

impl fmt::Display for RingRngError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OS CSPRNG failure")
    }
}

impl std::error::Error for RingRngError {}

impl rand_core::TryRng for RingRng {
    type Error = RingRngError;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.try_fill_bytes(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.try_fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0.fill(dst).map_err(|_| RingRngError)
    }
}

impl rand_core::TryCryptoRng for RingRng {}

/// Held key material inside software or simulated HSM/KMS engines.
enum RawKeyMaterial {
    Rsa {
        private_key: Box<rsa::PrivateKey>,
        spki_der: Vec<u8>,
        /// PKCS#1 `RSAPublicKey` DER for `ring` cross-verification.
        pkcs1_pub_der: Vec<u8>,
    },
    EcdsaP256 {
        pkcs8_der: Vec<u8>,
        spki_der: Vec<u8>,
        public_point: Vec<u8>,
    },
    EcdsaP384 {
        pkcs8_der: Vec<u8>,
        spki_der: Vec<u8>,
        public_point: Vec<u8>,
    },
}

impl Drop for RawKeyMaterial {
    fn drop(&mut self) {
        match self {
            Self::Rsa { .. } => {
                // `rsa::PrivateKey` implements `ZeroizeOnDrop`.
            }
            Self::EcdsaP256 { pkcs8_der, .. } | Self::EcdsaP384 { pkcs8_der, .. } => {
                pkcs8_der.zeroize();
            }
        }
    }
}

impl RawKeyMaterial {
    fn generate(algorithm: SigningKeyAlgorithm) -> Result<Self, KmsError> {
        let sys_rng = SystemRandom::new();
        match algorithm {
            SigningKeyAlgorithm::Rsa2048
            | SigningKeyAlgorithm::Rsa3072
            | SigningKeyAlgorithm::Rsa4096 => {
                let bits = algorithm
                    .rsa_bits()
                    .ok_or_else(|| KmsError::Crypto("missing RSA bit size".to_owned()))?;
                let mut rng = RingRng::new();
                let private_key = rsa::PrivateKey::new(&mut rng, bits)
                    .map_err(|e| KmsError::Crypto(format!("RSA-{bits} keygen failed: {e}")))?;
                Self::from_rsa(private_key)
            }
            SigningKeyAlgorithm::EcdsaP256 => {
                let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &sys_rng)
                    .map_err(|_| KmsError::Crypto("ECDSA P-256 keygen failed".to_owned()))?;
                Self::from_ec_pkcs8(algorithm, pkcs8.as_ref())
            }
            SigningKeyAlgorithm::EcdsaP384 => {
                let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &sys_rng)
                    .map_err(|_| KmsError::Crypto("ECDSA P-384 keygen failed".to_owned()))?;
                Self::from_ec_pkcs8(algorithm, pkcs8.as_ref())
            }
        }
    }

    fn from_rsa(private_key: rsa::PrivateKey) -> Result<Self, KmsError> {
        let pkcs1_pub_der = encode_rsa_pkcs1_public_key(&private_key)?;
        let spki_der = encode_rsa_spki(&pkcs1_pub_der)?;
        Ok(Self::Rsa {
            private_key: Box::new(private_key),
            spki_der,
            pkcs1_pub_der,
        })
    }

    fn from_ec_pkcs8(algorithm: SigningKeyAlgorithm, pkcs8: &[u8]) -> Result<Self, KmsError> {
        let p256 = algorithm == SigningKeyAlgorithm::EcdsaP256;
        let (curve, signing) = if p256 {
            (OID_CURVE_P256, &ECDSA_P256_SHA256_ASN1_SIGNING)
        } else {
            (OID_CURVE_P384, &ECDSA_P384_SHA384_ASN1_SIGNING)
        };
        let pair = EcdsaKeyPair::from_pkcs8(signing, pkcs8, &SystemRandom::new())
            .map_err(|_| KmsError::Crypto(format!("{} parse failed", algorithm.as_str())))?;
        let public_point = pair.public_key().as_ref().to_vec();
        let spki_der = encode_ec_spki(curve, &public_point)?;
        let pkcs8_der = pkcs8.to_vec();
        Ok(if p256 {
            Self::EcdsaP256 {
                pkcs8_der,
                spki_der,
                public_point,
            }
        } else {
            Self::EcdsaP384 {
                pkcs8_der,
                spki_der,
                public_point,
            }
        })
    }

    fn spki_der(&self) -> &[u8] {
        match self {
            Self::Rsa { spki_der, .. }
            | Self::EcdsaP256 { spki_der, .. }
            | Self::EcdsaP384 { spki_der, .. } => spki_der,
        }
    }

    fn sign(&self, digest_alg: DigestAlgorithm, data: &[u8]) -> Result<Vec<u8>, KmsError> {
        let sys_rng = SystemRandom::new();
        match self {
            Self::Rsa { private_key, .. } => {
                let digest_info = rsa_digest_info(digest_alg, data);
                let mut rng = RingRng::new();
                private_key
                    .sign_with_rng(&mut rng, Pkcs1v15Sign::new_unprefixed(), &digest_info)
                    .map_err(|e| KmsError::Crypto(format!("RSA signing failed: {e}")))
            }
            Self::EcdsaP256 { pkcs8_der, .. } => {
                if digest_alg != DigestAlgorithm::Sha256 {
                    return Err(KmsError::IncompatibleDigest {
                        key_alg: SigningKeyAlgorithm::EcdsaP256,
                        digest_alg,
                    });
                }
                let pair =
                    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8_der, &sys_rng)
                        .map_err(|_| KmsError::Crypto("failed to load P-256 key".to_owned()))?;
                let sig = pair
                    .sign(&sys_rng, data)
                    .map_err(|_| KmsError::Crypto("ECDSA P-256 signing failed".to_owned()))?;
                Ok(sig.as_ref().to_vec())
            }
            Self::EcdsaP384 { pkcs8_der, .. } => {
                if digest_alg != DigestAlgorithm::Sha384 {
                    return Err(KmsError::IncompatibleDigest {
                        key_alg: SigningKeyAlgorithm::EcdsaP384,
                        digest_alg,
                    });
                }
                let pair =
                    EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, pkcs8_der, &sys_rng)
                        .map_err(|_| KmsError::Crypto("failed to load P-384 key".to_owned()))?;
                let sig = pair
                    .sign(&sys_rng, data)
                    .map_err(|_| KmsError::Crypto("ECDSA P-384 signing failed".to_owned()))?;
                Ok(sig.as_ref().to_vec())
            }
        }
    }

    fn verify(
        &self,
        digest_alg: DigestAlgorithm,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, KmsError> {
        match self {
            Self::Rsa { pkcs1_pub_der, .. } => {
                let alg = match digest_alg {
                    DigestAlgorithm::Sha256 => &RSA_PKCS1_2048_8192_SHA256,
                    DigestAlgorithm::Sha384 => &RSA_PKCS1_2048_8192_SHA384,
                };
                let verifier = UnparsedPublicKey::new(alg, pkcs1_pub_der);
                Ok(verifier.verify(data, signature).is_ok())
            }
            Self::EcdsaP256 { public_point, .. } => {
                if digest_alg != DigestAlgorithm::Sha256 {
                    return Err(KmsError::IncompatibleDigest {
                        key_alg: SigningKeyAlgorithm::EcdsaP256,
                        digest_alg,
                    });
                }
                let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public_point);
                Ok(verifier.verify(data, signature).is_ok())
            }
            Self::EcdsaP384 { public_point, .. } => {
                if digest_alg != DigestAlgorithm::Sha384 {
                    return Err(KmsError::IncompatibleDigest {
                        key_alg: SigningKeyAlgorithm::EcdsaP384,
                        digest_alg,
                    });
                }
                let verifier = UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, public_point);
                Ok(verifier.verify(data, signature).is_ok())
            }
        }
    }

    /// Serialises private key material as structured DER bytes for encrypted
    /// offline root backup (never PEM-armoured with header lines).
    fn private_backup_bytes(&self) -> Result<Vec<u8>, KmsError> {
        match self {
            Self::Rsa { private_key, .. } => {
                use rsa::traits::PrivateKeyParts as _;
                let primes = private_key.primes();
                if primes.len() < 2 {
                    return Err(KmsError::Crypto("RSA key missing CRT primes".to_owned()));
                }
                let parts = vec![
                    der_integer(&[0])?,
                    der_integer(&private_key.n_bytes())?,
                    der_integer(&private_key.e_bytes())?,
                    der_integer(&private_key.d().to_be_bytes())?,
                    der_integer(&primes[0].to_be_bytes())?,
                    der_integer(&primes[1].to_be_bytes())?,
                ];
                der_sequence(&parts)
            }
            Self::EcdsaP256 { pkcs8_der, .. } | Self::EcdsaP384 { pkcs8_der, .. } => {
                Ok(pkcs8_der.clone())
            }
        }
    }
}

fn rsa_digest_info(digest_alg: DigestAlgorithm, data: &[u8]) -> Vec<u8> {
    match digest_alg {
        DigestAlgorithm::Sha256 => {
            let hash = Sha256::digest(data);
            let mut out = Vec::with_capacity(SHA256_DIGEST_INFO_PREFIX.len() + hash.len());
            out.extend_from_slice(&SHA256_DIGEST_INFO_PREFIX);
            out.extend_from_slice(&hash);
            out
        }
        DigestAlgorithm::Sha384 => {
            let hash = Sha384::digest(data);
            let mut out = Vec::with_capacity(SHA384_DIGEST_INFO_PREFIX.len() + hash.len());
            out.extend_from_slice(&SHA384_DIGEST_INFO_PREFIX);
            out.extend_from_slice(&hash);
            out
        }
    }
}

/// Verifies a signature against an arbitrary DER `SubjectPublicKeyInfo`.
pub fn verify_with_spki_der(
    spki_der: &[u8],
    algorithm: SigningKeyAlgorithm,
    digest_alg: DigestAlgorithm,
    data: &[u8],
    signature: &[u8],
) -> Result<bool, KmsError> {
    let bit_string = extract_spki_subject_public_key_bytes(spki_der)?;
    match algorithm {
        SigningKeyAlgorithm::Rsa2048
        | SigningKeyAlgorithm::Rsa3072
        | SigningKeyAlgorithm::Rsa4096 => {
            let alg = match digest_alg {
                DigestAlgorithm::Sha256 => &RSA_PKCS1_2048_8192_SHA256,
                DigestAlgorithm::Sha384 => &RSA_PKCS1_2048_8192_SHA384,
            };
            let verifier = UnparsedPublicKey::new(alg, bit_string);
            Ok(verifier.verify(data, signature).is_ok())
        }
        SigningKeyAlgorithm::EcdsaP256 => {
            if digest_alg != DigestAlgorithm::Sha256 {
                return Err(KmsError::IncompatibleDigest {
                    key_alg: algorithm,
                    digest_alg,
                });
            }
            let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, bit_string);
            Ok(verifier.verify(data, signature).is_ok())
        }
        SigningKeyAlgorithm::EcdsaP384 => {
            if digest_alg != DigestAlgorithm::Sha384 {
                return Err(KmsError::IncompatibleDigest {
                    key_alg: algorithm,
                    digest_alg,
                });
            }
            let verifier = UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, bit_string);
            Ok(verifier.verify(data, signature).is_ok())
        }
    }
}

fn extract_spki_subject_public_key_bytes(spki_der: &[u8]) -> Result<&[u8], KmsError> {
    let mut outer = crate::mgmt::identity::der::Reader::new(spki_der);
    let mut seq = outer
        .sequence()
        .map_err(|e| KmsError::Crypto(format!("invalid SPKI DER: {e}")))?;
    let _alg = seq
        .sequence()
        .map_err(|e| KmsError::Crypto(format!("invalid SPKI AlgorithmIdentifier: {e}")))?;
    let bit_str = seq
        .read(0x03)
        .map_err(|e| KmsError::Crypto(format!("invalid SPKI BIT STRING: {e}")))?;
    let (&unused, payload) = bit_str
        .split_first()
        .ok_or_else(|| KmsError::Crypto("empty SPKI BIT STRING".to_owned()))?;
    if unused != 0 {
        return Err(KmsError::Crypto(
            "SPKI BIT STRING has non-zero unused bits".to_owned(),
        ));
    }
    Ok(payload)
}

fn encode_rsa_pkcs1_public_key(key: &rsa::PrivateKey) -> Result<Vec<u8>, KmsError> {
    let n = der_integer(&key.n_bytes())?;
    let e = der_integer(&key.e_bytes())?;
    der_sequence(&[n, e])
}

fn encode_rsa_spki(pkcs1_pub_der: &[u8]) -> Result<Vec<u8>, KmsError> {
    let alg = der_sequence(&[der_tlv(0x06, OID_RSA_ENCRYPTION)?, der_tlv(0x05, &[])?])?;
    let bits = der_bit_string(pkcs1_pub_der)?;
    der_sequence(&[alg, bits])
}

fn encode_ec_spki(curve_oid: &[u8], public_point: &[u8]) -> Result<Vec<u8>, KmsError> {
    let alg = der_sequence(&[der_tlv(0x06, OID_EC_PUBLIC_KEY)?, der_tlv(0x06, curve_oid)?])?;
    let bits = der_bit_string(public_point)?;
    der_sequence(&[alg, bits])
}

// ============================================================================
// DER encoding helpers (shared across `signing_ca`)
// ============================================================================

/// Encodes an ASN.1 DER TLV.
pub(crate) fn der_tlv(tag: u8, body: &[u8]) -> Result<Vec<u8>, KmsError> {
    let len = body.len();
    let mut out = Vec::with_capacity(1 + 5 + len);
    out.push(tag);
    if len < 0x80 {
        out.push(
            u8::try_from(len).map_err(|_| KmsError::Crypto("DER length overflow".to_owned()))?,
        );
    } else if len <= 0xff {
        out.push(0x81);
        out.push(
            u8::try_from(len).map_err(|_| KmsError::Crypto("DER length overflow".to_owned()))?,
        );
    } else if len <= 0xffff {
        let len_u16 =
            u16::try_from(len).map_err(|_| KmsError::Crypto("DER length overflow".to_owned()))?;
        out.push(0x82);
        out.extend_from_slice(&len_u16.to_be_bytes());
    } else if len <= 0x00ff_ffff {
        let len_u32 =
            u32::try_from(len).map_err(|_| KmsError::Crypto("DER length overflow".to_owned()))?;
        let bytes = len_u32.to_be_bytes();
        out.push(0x83);
        out.extend_from_slice(&bytes[1..4]);
    } else {
        let len_u32 =
            u32::try_from(len).map_err(|_| KmsError::Crypto("DER length overflow".to_owned()))?;
        out.push(0x84);
        out.extend_from_slice(&len_u32.to_be_bytes());
    }
    out.extend_from_slice(body);
    Ok(out)
}

/// Encodes a DER `SEQUENCE` from pre-encoded child elements.
pub(crate) fn der_sequence(parts: &[Vec<u8>]) -> Result<Vec<u8>, KmsError> {
    let total: usize = parts.iter().map(Vec::len).sum();
    let mut body = Vec::with_capacity(total);
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

/// Encodes a DER `SET` from pre-encoded child elements (sorted lexicographically
/// as required by DER §11.6).
pub(crate) fn der_set(parts: &[Vec<u8>]) -> Result<Vec<u8>, KmsError> {
    let mut sorted: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    sorted.sort_unstable();
    let total: usize = sorted.iter().map(|s| s.len()).sum();
    let mut body = Vec::with_capacity(total);
    for p in sorted {
        body.extend_from_slice(p);
    }
    der_tlv(0x31, &body)
}

/// Encodes a non-negative DER `INTEGER` from big-endian magnitude bytes.
pub(crate) fn der_integer(mag: &[u8]) -> Result<Vec<u8>, KmsError> {
    let stripped: Vec<u8> = mag.iter().copied().skip_while(|&b| b == 0).collect();
    let mut body = if stripped.is_empty() {
        vec![0u8]
    } else {
        stripped
    };
    if body[0] & 0x80 != 0 {
        body.insert(0, 0);
    }
    der_tlv(0x02, &body)
}

/// Encodes a DER `BIT STRING` with 0 unused bits.
pub(crate) fn der_bit_string(bytes: &[u8]) -> Result<Vec<u8>, KmsError> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0u8);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

/// Encodes a DER `OCTET STRING`.
pub(crate) fn der_octet_string(bytes: &[u8]) -> Result<Vec<u8>, KmsError> {
    der_tlv(0x04, bytes)
}

/// Encodes a DER `UTF8String`.
pub(crate) fn der_utf8_string(s: &str) -> Result<Vec<u8>, KmsError> {
    der_tlv(0x0c, s.as_bytes())
}

/// Encodes a DER `BOOLEAN`.
pub(crate) fn der_boolean(v: bool) -> Result<Vec<u8>, KmsError> {
    der_tlv(0x01, &[if v { 0xff } else { 0x00 }])
}

/// Encodes a dotted OID string (e.g. `"1.3.6.1.5.5.7.3.3"`) as a DER `OBJECT IDENTIFIER`.
pub(crate) fn der_oid_str(dotted: &str) -> Result<Vec<u8>, KmsError> {
    let arcs: Vec<u64> = dotted
        .split('.')
        .map(|part| {
            part.parse::<u64>()
                .map_err(|_| KmsError::Crypto(format!("invalid OID arc in '{dotted}'")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if arcs.len() < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] >= 40) {
        return Err(KmsError::Crypto(format!("invalid OID '{dotted}'")));
    }
    let first = arcs[0]
        .checked_mul(40)
        .and_then(|v| v.checked_add(arcs[1]))
        .ok_or_else(|| KmsError::Crypto("OID overflow".to_owned()))?;
    let mut body = Vec::new();
    encode_oid_arc(first, &mut body);
    for &arc in &arcs[2..] {
        encode_oid_arc(arc, &mut body);
    }
    der_tlv(0x06, &body)
}

fn encode_oid_arc(mut val: u64, out: &mut Vec<u8>) {
    let mut buf = [0u8; 10];
    let mut idx = buf.len();
    loop {
        idx -= 1;
        buf[idx] = (val & 0x7f) as u8;
        val >>= 7;
        if val == 0 {
            break;
        }
    }
    let last = buf.len() - 1;
    for byte in &mut buf[idx..last] {
        *byte |= 0x80;
    }
    out.extend_from_slice(&buf[idx..]);
}

/// Encodes a lowercase hex string from raw bytes.
#[must_use]
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(TABLE[usize::from(b >> 4)] as char);
        out.push(TABLE[usize::from(b & 0x0f)] as char);
    }
    out
}

/// Computes lowercase hex SHA-256 of `data`.
#[must_use]
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex_lower(&Sha256::digest(data))
}

fn generate_key_id(prefix: &str, spki_sha256: &str) -> String {
    let rng = SystemRandom::new();
    let mut rand_bytes = [0u8; 6];
    let _ = rng.fill(&mut rand_bytes);
    let suffix = hex_lower(&rand_bytes);
    let short_spki = &spki_sha256[..12.min(spki_sha256.len())];
    format!("{prefix}-{short_spki}-{suffix}")
}

fn encrypt_key_backup(
    key_id: &str,
    algorithm: SigningKeyAlgorithm,
    spki_sha256: &str,
    mut plaintext: Vec<u8>,
    passphrase: &str,
    argon2_memory_kib: u32,
) -> Result<EncryptedKeyExport, KmsError> {
    if passphrase.len() < 12 {
        plaintext.zeroize();
        return Err(KmsError::InvalidPassphrase(
            "offline root export passphrase must be at least 12 characters".to_owned(),
        ));
    }
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rng.fill(&mut salt)
        .map_err(|_| KmsError::Crypto("CSPRNG failure generating salt".to_owned()))?;
    rng.fill(&mut nonce_bytes)
        .map_err(|_| KmsError::Crypto("CSPRNG failure generating nonce".to_owned()))?;

    let params = Params::new(argon2_memory_kib, 2, 1, Some(32))
        .map_err(|e| KmsError::Crypto(format!("invalid Argon2id parameters: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut derived_key = [0u8; 32];
    argon
        .hash_password_into(passphrase.as_bytes(), &salt, &mut derived_key)
        .map_err(|e| KmsError::Crypto(format!("Argon2id key derivation failed: {e}")))?;

    let unbound = UnboundKey::new(&AES_256_GCM, &derived_key)
        .map_err(|_| KmsError::Crypto("failed to initialize AES-256-GCM key".to_owned()))?;
    derived_key.zeroize();

    let key = LessSafeKey::new(unbound);
    let aad_str = format!("palisade-offline-root-v1:{key_id}:{spki_sha256}");
    let mut sealed = plaintext.clone();
    plaintext.zeroize();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(aad_str.as_bytes()),
        &mut sealed,
    )
    .map_err(|_| KmsError::Crypto("AES-256-GCM seal failed".to_owned()))?;

    Ok(EncryptedKeyExport {
        format_version: 1,
        key_id: key_id.to_owned(),
        algorithm,
        kdf: "argon2id".to_owned(),
        salt_b64: B64.encode(salt),
        cipher: "aes-256-gcm".to_owned(),
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(sealed),
        spki_sha256: spki_sha256.to_owned(),
    })
}

/// Decrypts an [`EncryptedKeyExport`] envelope to verify passphrase and
/// round-trip integrity (for offline recovery ceremonies and tests).
pub fn decrypt_key_backup(
    export: &EncryptedKeyExport,
    passphrase: &str,
    argon2_memory_kib: u32,
) -> Result<Vec<u8>, KmsError> {
    let salt = B64
        .decode(&export.salt_b64)
        .map_err(|_| KmsError::Crypto("invalid base64 salt".to_owned()))?;
    let nonce_vec = B64
        .decode(&export.nonce_b64)
        .map_err(|_| KmsError::Crypto("invalid base64 nonce".to_owned()))?;
    let nonce_bytes: [u8; NONCE_LEN] = nonce_vec
        .try_into()
        .map_err(|_| KmsError::Crypto("invalid nonce length".to_owned()))?;
    let mut buf = B64
        .decode(&export.ciphertext_b64)
        .map_err(|_| KmsError::Crypto("invalid base64 ciphertext".to_owned()))?;

    let params = Params::new(argon2_memory_kib, 2, 1, Some(32))
        .map_err(|e| KmsError::Crypto(format!("invalid Argon2id parameters: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut derived_key = [0u8; 32];
    argon
        .hash_password_into(passphrase.as_bytes(), &salt, &mut derived_key)
        .map_err(|e| KmsError::Crypto(format!("Argon2id key derivation failed: {e}")))?;

    let unbound = UnboundKey::new(&AES_256_GCM, &derived_key)
        .map_err(|_| KmsError::Crypto("failed to initialize AES-256-GCM key".to_owned()))?;
    derived_key.zeroize();

    let key = LessSafeKey::new(unbound);
    let aad_str = format!(
        "palisade-offline-root-v1:{}:{}",
        export.key_id, export.spki_sha256
    );
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad_str.as_bytes()),
            &mut buf,
        )
        .map_err(|_| KmsError::InvalidPassphrase("decryption authentication failed".to_owned()))?;
    Ok(plain.to_vec())
}

// ============================================================================
// 1. SoftwareKeyStore (dev/test only — emits warning banner)
// ============================================================================

#[derive(Serialize, Deserialize)]
struct StoredSoftwareKey {
    info: ManagedKeyInfo,
    material: RawKeyMaterial,
}

/// A private key in the database. Its kind is encrypted, and it refuses to
/// be serialised for anything else.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum StoredKeyMaterial {
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
        #[serde(with = "secret_bytes")]
        d: Zeroizing<Vec<u8>>,
        #[serde(with = "secret_bytes")]
        p: Zeroizing<Vec<u8>>,
        #[serde(with = "secret_bytes")]
        q: Zeroizing<Vec<u8>>,
    },
    EcdsaP256(#[serde(with = "secret_bytes")] Zeroizing<Vec<u8>>),
    EcdsaP384(#[serde(with = "secret_bytes")] Zeroizing<Vec<u8>>),
}

impl Serialize for RawKeyMaterial {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let stored = match self {
            Self::Rsa { private_key, .. } => {
                use rsa::traits::PrivateKeyParts as _;
                let [p, q] = private_key.primes() else {
                    return Err(serde::ser::Error::custom("an RSA key needs two primes"));
                };
                StoredKeyMaterial::Rsa {
                    n: private_key.n_bytes().to_vec(),
                    e: private_key.e_bytes().to_vec(),
                    d: Zeroizing::new(private_key.d().to_be_bytes().to_vec()),
                    p: Zeroizing::new(p.to_be_bytes().to_vec()),
                    q: Zeroizing::new(q.to_be_bytes().to_vec()),
                }
            }
            Self::EcdsaP256 { pkcs8_der, .. } => {
                StoredKeyMaterial::EcdsaP256(Zeroizing::new(pkcs8_der.clone()))
            }
            Self::EcdsaP384 { pkcs8_der, .. } => {
                StoredKeyMaterial::EcdsaP384(Zeroizing::new(pkcs8_der.clone()))
            }
        };
        stored.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RawKeyMaterial {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let loaded = match StoredKeyMaterial::deserialize(deserializer)? {
            StoredKeyMaterial::Rsa { n, e, d, p, q } => {
                let int = |bytes: &[u8]| BoxedUint::from_be_slice_vartime(bytes);
                let primes = vec![int(&p), int(&q)];
                rsa::PrivateKey::from_components(int(&n), int(&e), int(&d), primes)
                    .map_err(|e| KmsError::Crypto(format!("invalid RSA key: {e}")))
                    .and_then(Self::from_rsa)
            }
            StoredKeyMaterial::EcdsaP256(der) => {
                Self::from_ec_pkcs8(SigningKeyAlgorithm::EcdsaP256, &der)
            }
            StoredKeyMaterial::EcdsaP384(der) => {
                Self::from_ec_pkcs8(SigningKeyAlgorithm::EcdsaP384, &der)
            }
        };
        loaded.map_err(serde::de::Error::custom)
    }
}

/// Development and testing software [`KeyStore`].
///
/// Logs [`SOFTWARE_KEYSTORE_WARNING_BANNER`] on creation and surfaces a
/// critical warning through [`KeyStore::warnings`]. Supports encrypted
/// offline root export when a key is generated with `exportable: true`.
pub struct SoftwareKeyStore {
    keys: Tracked<BTreeMap<String, StoredSoftwareKey>>,
    argon2_memory_kib: u32,
}

impl fmt::Debug for SoftwareKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwareKeyStore")
            .field("backend", &KeyBackendKind::Software)
            .finish()
    }
}

impl Default for SoftwareKeyStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SoftwareKeyStore {
    /// Creates a new development/test [`SoftwareKeyStore`] and logs the
    /// dev/test-only warning banner.
    #[must_use]
    pub fn new() -> Self {
        tracing::warn!("{SOFTWARE_KEYSTORE_WARNING_BANNER}");
        Self {
            keys: Tracked::default(),
            argon2_memory_kib: 16_384,
        }
    }

    /// Creates a fast [`SoftwareKeyStore`] with lightweight Argon2id parameters
    /// for unit and integration tests.
    #[must_use]
    pub fn for_tests() -> Self {
        tracing::warn!("{SOFTWARE_KEYSTORE_WARNING_BANNER}");
        Self {
            keys: Tracked::default(),
            argon2_memory_kib: 1024,
        }
    }

    fn lock(&self) -> TrackedGuard<'_, BTreeMap<String, StoredSoftwareKey>> {
        lock_tracked(&self.keys)
    }
}

impl KeyStore for SoftwareKeyStore {
    fn backend_kind(&self) -> KeyBackendKind {
        KeyBackendKind::Software
    }

    fn is_exportable(&self) -> bool {
        true
    }

    fn generate_key(&self, tenant_id: &str, spec: KeySpec) -> Result<ManagedKeyInfo, KmsError> {
        let material = RawKeyMaterial::generate(spec.algorithm)?;
        let spki_der = material.spki_der().to_vec();
        let spki_sha256 = sha256_hex(&spki_der);
        let key_id = generate_key_id("sw", &spki_sha256);

        let mut warnings = self.warnings();
        if let Some(w) = spec.algorithm.os_ci_lint_warning() {
            warnings.push(w);
        }

        let info = ManagedKeyInfo {
            key_id: key_id.clone(),
            tenant_id: tenant_id.to_owned(),
            label: spec.label,
            algorithm: spec.algorithm,
            backend: KeyBackendKind::Software,
            exportable: spec.exportable,
            spki_der,
            spki_sha256,
            warnings,
        };
        self.lock().insert(
            key_id,
            StoredSoftwareKey {
                info: info.clone(),
                material,
            },
        );
        Ok(info)
    }

    fn get_key(&self, key_id: &str) -> Result<ManagedKeyInfo, KmsError> {
        self.lock()
            .get(key_id)
            .map(|entry| entry.info.clone())
            .ok_or_else(|| KmsError::KeyNotFound(key_id.to_owned()))
    }

    fn sign(
        &self,
        key_id: &str,
        digest_alg: DigestAlgorithm,
        data: &[u8],
    ) -> Result<Vec<u8>, KmsError> {
        let guard = self.lock();
        let entry = guard
            .get(key_id)
            .ok_or_else(|| KmsError::KeyNotFound(key_id.to_owned()))?;
        entry.material.sign(digest_alg, data)
    }

    fn verify(
        &self,
        key_id: &str,
        digest_alg: DigestAlgorithm,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, KmsError> {
        let guard = self.lock();
        let entry = guard
            .get(key_id)
            .ok_or_else(|| KmsError::KeyNotFound(key_id.to_owned()))?;
        entry.material.verify(digest_alg, data, signature)
    }

    fn export_encrypted_key(
        &self,
        key_id: &str,
        passphrase: &str,
    ) -> Result<EncryptedKeyExport, KmsError> {
        let guard = self.lock();
        let entry = guard
            .get(key_id)
            .ok_or_else(|| KmsError::KeyNotFound(key_id.to_owned()))?;
        if !entry.info.exportable {
            return Err(KmsError::NonExportable {
                key_id: key_id.to_owned(),
                backend: KeyBackendKind::Software,
            });
        }
        let raw = entry.material.private_backup_bytes()?;
        encrypt_key_backup(
            key_id,
            entry.info.algorithm,
            &entry.info.spki_sha256,
            raw,
            passphrase,
            self.argon2_memory_kib,
        )
    }

    fn delete_key(&self, key_id: &str) -> Result<(), KmsError> {
        self.lock()
            .remove(key_id)
            .map(|_| ())
            .ok_or_else(|| KmsError::KeyNotFound(key_id.to_owned()))
    }

    fn warnings(&self) -> Vec<KmsWarning> {
        vec![KmsWarning {
            code: WARN_SOFTWARE_KEYSTORE.to_owned(),
            severity: WarningSeverity::Critical,
            message: SOFTWARE_KEYSTORE_WARNING_BANNER.to_owned(),
        }]
    }

    fn parts(&self) -> Vec<Part<'_>> {
        vec![part!(self.keys, "signing_key", self, |_, v| Some(
            v.info.tenant_id.clone()
        ))]
    }
}

// ============================================================================
// 2. HsmKeyStore (non-exportable PKCS#11 HSM seam)
// ============================================================================

/// Pluggable hardware security module driver interface (e.g. PKCS#11 token).
///
/// Implementations never expose private key bytes outside the token boundary.
pub trait HsmDriver: Send + Sync {
    /// Human-readable token/slot identifier.
    fn token_label(&self) -> &str;

    /// Generates a non-exportable key pair inside the HSM slot.
    fn generate_key_pair(
        &self,
        label: &str,
        algorithm: SigningKeyAlgorithm,
    ) -> Result<(String, Vec<u8>), KmsError>;

    /// Computes a signature inside the HSM token.
    fn sign(
        &self,
        handle: &str,
        digest_alg: DigestAlgorithm,
        data: &[u8],
    ) -> Result<Vec<u8>, KmsError>;

    /// Verifies a signature against the HSM-stored public key.
    fn verify(
        &self,
        handle: &str,
        digest_alg: DigestAlgorithm,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, KmsError>;

    /// Destroys a key object inside the HSM token.
    fn destroy_key(&self, handle: &str) -> Result<(), KmsError>;
}

/// In-memory simulated PKCS#11 HSM driver for CI and integration testing.
///
/// Generates real cryptographic keys and performs real signing while strictly
/// enforcing non-exportability.
#[derive(Default)]
pub struct SimulatedHsmDriver {
    token_label: String,
    keys: Mutex<BTreeMap<String, RawKeyMaterial>>,
}

impl fmt::Debug for SimulatedHsmDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimulatedHsmDriver")
            .field("token_label", &self.token_label)
            .finish()
    }
}

impl SimulatedHsmDriver {
    /// Creates a new simulated HSM token with the given slot label.
    #[must_use]
    pub fn new(token_label: impl Into<String>) -> Self {
        Self {
            token_label: token_label.into(),
            keys: Mutex::new(BTreeMap::new()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, RawKeyMaterial>> {
        self.keys.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl HsmDriver for SimulatedHsmDriver {
    fn token_label(&self) -> &str {
        &self.token_label
    }

    fn generate_key_pair(
        &self,
        _label: &str,
        algorithm: SigningKeyAlgorithm,
    ) -> Result<(String, Vec<u8>), KmsError> {
        let material = RawKeyMaterial::generate(algorithm)?;
        let spki_der = material.spki_der().to_vec();
        let spki_sha256 = sha256_hex(&spki_der);
        let handle = generate_key_id("hsm", &spki_sha256);
        self.lock().insert(handle.clone(), material);
        Ok((handle, spki_der))
    }

    fn sign(
        &self,
        handle: &str,
        digest_alg: DigestAlgorithm,
        data: &[u8],
    ) -> Result<Vec<u8>, KmsError> {
        let guard = self.lock();
        let material = guard
            .get(handle)
            .ok_or_else(|| KmsError::KeyNotFound(handle.to_owned()))?;
        material.sign(digest_alg, data)
    }

    fn verify(
        &self,
        handle: &str,
        digest_alg: DigestAlgorithm,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, KmsError> {
        let guard = self.lock();
        let material = guard
            .get(handle)
            .ok_or_else(|| KmsError::KeyNotFound(handle.to_owned()))?;
        material.verify(digest_alg, data, signature)
    }

    fn destroy_key(&self, handle: &str) -> Result<(), KmsError> {
        self.lock()
            .remove(handle)
            .map(|_| ())
            .ok_or_else(|| KmsError::KeyNotFound(handle.to_owned()))
    }
}

/// Non-exportable HSM-backed [`KeyStore`].
pub struct HsmKeyStore {
    driver: Arc<dyn HsmDriver>,
    meta: Mutex<BTreeMap<String, ManagedKeyInfo>>,
}

impl fmt::Debug for HsmKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HsmKeyStore")
            .field("token_label", &self.driver.token_label())
            .field("exportable", &false)
            .finish()
    }
}

impl HsmKeyStore {
    /// Wraps a pluggable [`HsmDriver`] in a non-exportable [`HsmKeyStore`].
    #[must_use]
    pub fn new(driver: Arc<dyn HsmDriver>) -> Self {
        Self {
            driver,
            meta: Mutex::new(BTreeMap::new()),
        }
    }

    /// Creates an [`HsmKeyStore`] backed by [`SimulatedHsmDriver`] for tests.
    #[must_use]
    pub fn simulated(token_label: impl Into<String>) -> Self {
        Self::new(Arc::new(SimulatedHsmDriver::new(token_label)))
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, ManagedKeyInfo>> {
        self.meta.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl KeyStore for HsmKeyStore {
    fn backend_kind(&self) -> KeyBackendKind {
        KeyBackendKind::Pkcs11Hsm
    }

    fn is_exportable(&self) -> bool {
        false
    }

    fn generate_key(&self, tenant_id: &str, spec: KeySpec) -> Result<ManagedKeyInfo, KmsError> {
        let (handle, spki_der) = self.driver.generate_key_pair(&spec.label, spec.algorithm)?;
        let spki_sha256 = sha256_hex(&spki_der);
        let mut warnings = Vec::new();
        if let Some(w) = spec.algorithm.os_ci_lint_warning() {
            warnings.push(w);
        }
        let info = ManagedKeyInfo {
            key_id: handle.clone(),
            tenant_id: tenant_id.to_owned(),
            label: spec.label,
            algorithm: spec.algorithm,
            backend: KeyBackendKind::Pkcs11Hsm,
            // HSM private keys are strictly non-exportable regardless of request.
            exportable: false,
            spki_der,
            spki_sha256,
            warnings,
        };
        self.lock().insert(handle, info.clone());
        Ok(info)
    }

    fn get_key(&self, key_id: &str) -> Result<ManagedKeyInfo, KmsError> {
        self.lock()
            .get(key_id)
            .cloned()
            .ok_or_else(|| KmsError::KeyNotFound(key_id.to_owned()))
    }

    fn sign(
        &self,
        key_id: &str,
        digest_alg: DigestAlgorithm,
        data: &[u8],
    ) -> Result<Vec<u8>, KmsError> {
        self.driver.sign(key_id, digest_alg, data)
    }

    fn verify(
        &self,
        key_id: &str,
        digest_alg: DigestAlgorithm,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, KmsError> {
        self.driver.verify(key_id, digest_alg, data, signature)
    }

    fn export_encrypted_key(
        &self,
        key_id: &str,
        _passphrase: &str,
    ) -> Result<EncryptedKeyExport, KmsError> {
        Err(KmsError::NonExportable {
            key_id: key_id.to_owned(),
            backend: KeyBackendKind::Pkcs11Hsm,
        })
    }

    fn delete_key(&self, key_id: &str) -> Result<(), KmsError> {
        self.driver.destroy_key(key_id)?;
        let _ = self.lock().remove(key_id);
        Ok(())
    }

    fn warnings(&self) -> Vec<KmsWarning> {
        Vec::new()
    }
}

// ============================================================================
// 3. CloudKmsKeyStore (non-exportable cloud KMS seam)
// ============================================================================

/// Pluggable remote cloud key-management client trait.
///
/// Private keys live exclusively inside the remote KMS vault and are never
/// exportable.
pub trait CloudKmsClient: Send + Sync {
    /// Identifier for the configured remote KMS endpoint/vault.
    fn vault_name(&self) -> &str;

    /// Creates a new asymmetric signing key in the remote KMS.
    fn create_key(
        &self,
        tenant_id: &str,
        label: &str,
        algorithm: SigningKeyAlgorithm,
    ) -> Result<(String, Vec<u8>), KmsError>;

    /// Requests a remote signature operation over `data`.
    fn remote_sign(
        &self,
        key_ref: &str,
        digest_alg: DigestAlgorithm,
        data: &[u8],
    ) -> Result<Vec<u8>, KmsError>;

    /// Verifies a signature using the remote key's public key.
    fn remote_verify(
        &self,
        key_ref: &str,
        digest_alg: DigestAlgorithm,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, KmsError>;

    /// Schedules deletion of a key in the remote KMS.
    fn schedule_deletion(&self, key_ref: &str) -> Result<(), KmsError>;
}

/// In-memory mock [`CloudKmsClient`] for unit and integration tests.
pub struct MockCloudKmsClient {
    vault_name: String,
    keys: Mutex<BTreeMap<String, RawKeyMaterial>>,
}

impl fmt::Debug for MockCloudKmsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockCloudKmsClient")
            .field("vault_name", &self.vault_name)
            .finish()
    }
}

impl MockCloudKmsClient {
    /// Creates a new mock cloud KMS client.
    #[must_use]
    pub fn new(vault_name: impl Into<String>) -> Self {
        Self {
            vault_name: vault_name.into(),
            keys: Mutex::new(BTreeMap::new()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, RawKeyMaterial>> {
        self.keys.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl CloudKmsClient for MockCloudKmsClient {
    fn vault_name(&self) -> &str {
        &self.vault_name
    }

    fn create_key(
        &self,
        _tenant_id: &str,
        _label: &str,
        algorithm: SigningKeyAlgorithm,
    ) -> Result<(String, Vec<u8>), KmsError> {
        let material = RawKeyMaterial::generate(algorithm)?;
        let spki_der = material.spki_der().to_vec();
        let spki_sha256 = sha256_hex(&spki_der);
        let key_ref = generate_key_id("kms", &spki_sha256);
        self.lock().insert(key_ref.clone(), material);
        Ok((key_ref, spki_der))
    }

    fn remote_sign(
        &self,
        key_ref: &str,
        digest_alg: DigestAlgorithm,
        data: &[u8],
    ) -> Result<Vec<u8>, KmsError> {
        let guard = self.lock();
        let material = guard
            .get(key_ref)
            .ok_or_else(|| KmsError::KeyNotFound(key_ref.to_owned()))?;
        material.sign(digest_alg, data)
    }

    fn remote_verify(
        &self,
        key_ref: &str,
        digest_alg: DigestAlgorithm,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, KmsError> {
        let guard = self.lock();
        let material = guard
            .get(key_ref)
            .ok_or_else(|| KmsError::KeyNotFound(key_ref.to_owned()))?;
        material.verify(digest_alg, data, signature)
    }

    fn schedule_deletion(&self, key_ref: &str) -> Result<(), KmsError> {
        self.lock()
            .remove(key_ref)
            .map(|_| ())
            .ok_or_else(|| KmsError::KeyNotFound(key_ref.to_owned()))
    }
}

/// Non-exportable cloud KMS [`KeyStore`].
pub struct CloudKmsKeyStore {
    client: Arc<dyn CloudKmsClient>,
    meta: Mutex<BTreeMap<String, ManagedKeyInfo>>,
}

impl fmt::Debug for CloudKmsKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudKmsKeyStore")
            .field("vault_name", &self.client.vault_name())
            .field("exportable", &false)
            .finish()
    }
}

impl CloudKmsKeyStore {
    /// Wraps a pluggable [`CloudKmsClient`] in a non-exportable [`CloudKmsKeyStore`].
    #[must_use]
    pub fn new(client: Arc<dyn CloudKmsClient>) -> Self {
        Self {
            client,
            meta: Mutex::new(BTreeMap::new()),
        }
    }

    /// Creates a [`CloudKmsKeyStore`] backed by [`MockCloudKmsClient`] for tests.
    #[must_use]
    pub fn mock(vault_name: impl Into<String>) -> Self {
        Self::new(Arc::new(MockCloudKmsClient::new(vault_name)))
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, ManagedKeyInfo>> {
        self.meta.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl KeyStore for CloudKmsKeyStore {
    fn backend_kind(&self) -> KeyBackendKind {
        KeyBackendKind::CloudKms
    }

    fn is_exportable(&self) -> bool {
        false
    }

    fn generate_key(&self, tenant_id: &str, spec: KeySpec) -> Result<ManagedKeyInfo, KmsError> {
        let (key_ref, spki_der) = self
            .client
            .create_key(tenant_id, &spec.label, spec.algorithm)?;
        let spki_sha256 = sha256_hex(&spki_der);
        let mut warnings = Vec::new();
        if let Some(w) = spec.algorithm.os_ci_lint_warning() {
            warnings.push(w);
        }
        let info = ManagedKeyInfo {
            key_id: key_ref.clone(),
            tenant_id: tenant_id.to_owned(),
            label: spec.label,
            algorithm: spec.algorithm,
            backend: KeyBackendKind::CloudKms,
            exportable: false,
            spki_der,
            spki_sha256,
            warnings,
        };
        self.lock().insert(key_ref, info.clone());
        Ok(info)
    }

    fn get_key(&self, key_id: &str) -> Result<ManagedKeyInfo, KmsError> {
        self.lock()
            .get(key_id)
            .cloned()
            .ok_or_else(|| KmsError::KeyNotFound(key_id.to_owned()))
    }

    fn sign(
        &self,
        key_id: &str,
        digest_alg: DigestAlgorithm,
        data: &[u8],
    ) -> Result<Vec<u8>, KmsError> {
        self.client.remote_sign(key_id, digest_alg, data)
    }

    fn verify(
        &self,
        key_id: &str,
        digest_alg: DigestAlgorithm,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, KmsError> {
        self.client
            .remote_verify(key_id, digest_alg, data, signature)
    }

    fn export_encrypted_key(
        &self,
        key_id: &str,
        _passphrase: &str,
    ) -> Result<EncryptedKeyExport, KmsError> {
        Err(KmsError::NonExportable {
            key_id: key_id.to_owned(),
            backend: KeyBackendKind::CloudKms,
        })
    }

    fn delete_key(&self, key_id: &str) -> Result<(), KmsError> {
        self.client.schedule_deletion(key_id)?;
        let _ = self.lock().remove(key_id);
        Ok(())
    }

    fn warnings(&self) -> Vec<KmsWarning> {
        Vec::new()
    }
}
