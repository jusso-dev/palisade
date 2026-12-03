//! Key inventory, signed trust sets and signing for Palisade's internal PKI
//! (part of #224).
//!
//! Both the agent and the server need this code: the server builds and signs
//! trust sets, and the agent verifies them. ADR 0003 puts code shared by the
//! sibling binaries in `palisade-proto`. It cannot go in `palisade-core`,
//! which has no third-party dependencies and builds `no_std` for the kernel
//! driver, while signatures need `ring` (ADR 0008).
//!
//! - [`key`]: key IDs, purposes, algorithms, the key lifecycle and the
//!   device-certificate binding.
//! - [`trust_set`]: the signed trust-set manifest, its canonical encoding,
//!   and the agent's acceptance rule.
//! - [`signer`]: the [`Signer`] interface and an in-memory software back end.
//! - [`lifecycle`]: renewal, expiry-alert and rotation-overlap schedules,
//!   and trust-version adoption.
//! - [`time`]: validity windows with clock-skew tolerance, and the clock.
//! - [`unlock`]: break-glass unlock tokens (#222, mechanism A): the signed
//!   format and the agent's offline verification.
//! - [`secret_code`]: hashed break-glass stop codes and local CLI passwords
//!   (#222, mechanisms B and D).
//! - [`daily_code`]: offline rotating daily break-glass codes (#222,
//!   mechanism C).
//! - [`leaf_key`]: the software device key: enrolment proofs of possession
//!   and TLS handshake signatures (#223).
//! - `issue` (feature `issuance`): X.509 certificates and revocation lists
//!   for the CA hierarchy, signed through a [`Signer`].
//! - `kms` (feature `kms`): feature-gated cloud KMS [`Signer`] adapter over a
//!   pluggable client interface.
//! - `pkcs11` (feature `pkcs11`): feature-gated PKCS#11 / HSM [`Signer`]
//!   adapter over a pluggable token provider interface.
//!
//! Every signature covers a [`Domain`] prefix followed by the payload, so a
//! signature made for one purpose can never verify as another
//! (threat: T-signer-02). The only module that calls `ring` is the
//! crate-private `crypto` module.

#![forbid(unsafe_code)]

pub(crate) mod crypto;
pub mod daily_code;
pub mod escrow;
#[cfg(feature = "issuance")]
pub mod issue;
pub mod key;
#[cfg(feature = "kms")]
pub mod kms;
pub mod leaf_key;
pub mod lifecycle;
#[cfg(feature = "pkcs11")]
pub mod pkcs11;
pub mod qr;
pub mod sealed_key;
pub mod secret_code;
pub mod signer;
pub mod time;
pub mod trust_set;
pub mod unlock;

#[cfg(test)]
mod tests;

use std::fmt;

pub use key::{
    CertificateBinding, KeyAlgorithm, KeyBackend, KeyError, KeyPurpose, KeyRecord, KeyStatus,
    KeyType, Kid, PublicKey, SignatureAlgorithm, spki_sha256,
};
#[cfg(feature = "kms")]
pub use kms::{
    InMemoryKmsClient, KmsClient, KmsError, KmsKeyBinding, KmsRawSignature, KmsSignatureFormat,
    KmsSigner,
};
pub use lifecycle::{
    Adoption, ExpiryAlert, ExpiryAlerts, LifecycleError, RenewalPolicy, RenewalStatus,
    RotationPhase, RotationPlan,
};
#[cfg(feature = "pkcs11")]
pub use pkcs11::{
    CryptokiProvider, InMemoryPkcs11Provider, Pkcs11Error, Pkcs11KeyBinding, Pkcs11KeyHandle,
    Pkcs11Mechanism, Pkcs11Provider, Pkcs11Signer,
};
pub use sealed_key::{FileSigner, SealedKeyError, SealedKeyHeader};
pub use signer::{Signature, Signer, SignerError, SoftwareSigner, signs_x509};
pub use time::{Clock, FixedClock, SkewTolerance, SystemClock, TimeError, Validity};
pub use trust_set::{
    DecodeError, Rejection, SignedTrustSet, TrustAnchor, TrustSet, TrustSetError, TrustedKey,
    UpdateRootPointer, VerifyError,
};

/// What a signature is for. Each domain has its own prefix, and only keys of
/// the matching purposes may sign for it (threats: T-signer-02, T-signer-06).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Domain {
    /// A trust-set manifest. Signed by `root-ca` or `trust-set` keys.
    TrustSet,
    /// A policy bundle (#225). Signed by `policy-signing` keys.
    Policy,
    /// A break-glass unlock token (#222). Signed by `unlock-token` keys.
    Unlock,
    /// A signed device-release command for unmanaged uninstall (#222). Signed
    /// by `unlock-token` keys under a separate domain prefix.
    Release,
    /// Transaction-scoped update recovery approval, signed by an unlock key.
    Recovery,
    /// An enrolment request's proof of possession of the device key (#223).
    /// Signed by a device key ([`leaf_key::LeafKey`]), never by a key
    /// in a [`Signer`].
    Enrol,
    /// A certificate renewal request's proof of possession of the new device
    /// key (#223, #224). Signed by a device key ([`leaf_key::LeafKey`]),
    /// never by a key in a [`Signer`].
    Renew,
    /// An agent update manifest (#66, #226). Signed by `update-signing`
    /// keys, which the trust set names only through its update-root pointer
    /// ([`crate::update`]).
    Update,
    /// A curated application catalogue signed by a dedicated content key.
    Catalogue,
    /// A baseline export signed by a dedicated content key.
    Baseline,
    /// Offline scan archive. Only the fresh key generated for that scan may sign it.
    OfflineScan,
    /// A pre-generated install-time `agent.toml` bootstrap bundle (#57).
    /// Signed by `policy-signing` keys.
    BootstrapConfig,
    /// A signed event hash-chain initialisation or reset attestation (#63, #220).
    /// Signed by a device key ([`leaf_key::LeafKey`]), never by a key in a [`Signer`].
    ChainReset,
    /// A signed server command envelope (#62). Signed by `policy-signing` keys
    /// under a distinct domain prefix so a policy bundle signature can never
    /// verify as a command and vice versa.
    Command,
}

impl Domain {
    /// Every domain.
    pub const ALL: &'static [Self] = &[
        Self::TrustSet,
        Self::Policy,
        Self::Unlock,
        Self::Release,
        Self::Recovery,
        Self::Enrol,
        Self::Renew,
        Self::Update,
        Self::Catalogue,
        Self::Baseline,
        Self::OfflineScan,
        Self::BootstrapConfig,
        Self::ChainReset,
        Self::Command,
    ];

    /// The domain-separation prefix, including its terminating NUL byte.
    #[must_use]
    pub const fn prefix(self) -> &'static [u8] {
        match self {
            Self::TrustSet => b"palisade-trustset-v1\0",
            Self::Policy => b"palisade-policy-v1\0",
            Self::Unlock => b"palisade-unlock-v1\0",
            Self::Recovery => b"palisade-recovery-v2\0",
            Self::Release => b"palisade-release-v1\0",
            Self::Enrol => b"palisade-enrol-v1\0",
            Self::Renew => b"palisade-renew-v1\0",
            Self::Update => b"palisade-update-v1\0",
            Self::Catalogue => b"palisade-catalogue-v1\0",
            Self::Baseline => b"palisade-baseline-v2\0",
            Self::OfflineScan => b"palisade-offline-scan-v1\0",
            Self::BootstrapConfig => b"palisade-bootstrap-config-v1\0",
            Self::ChainReset => b"palisade-chain-reset-v1\0",
            Self::Command => b"palisade-command-v1\0",
        }
    }

    /// The prefix without its NUL, for messages.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::TrustSet => "palisade-trustset-v1",
            Self::Policy => "palisade-policy-v1",
            Self::Unlock => "palisade-unlock-v1",
            Self::Recovery => "palisade-recovery-v2",
            Self::Release => "palisade-release-v1",
            Self::Enrol => "palisade-enrol-v1",
            Self::Renew => "palisade-renew-v1",
            Self::Update => "palisade-update-v1",
            Self::Catalogue => "palisade-catalogue-v1",
            Self::Baseline => "palisade-baseline-v2",
            Self::OfflineScan => "palisade-offline-scan-v1",
            Self::BootstrapConfig => "palisade-bootstrap-config-v1",
            Self::ChainReset => "palisade-chain-reset-v1",
            Self::Command => "palisade-command-v1",
        }
    }

    /// Whether a key of `purpose` may sign for this domain. No purpose
    /// signs [`Self::Enrol`]: only a device key does, which is not in the
    /// key inventory.
    #[must_use]
    pub const fn signed_by(self, purpose: KeyPurpose) -> bool {
        matches!(
            (self, purpose),
            (Self::TrustSet, KeyPurpose::RootCa | KeyPurpose::TrustSet)
                | (
                    Self::Policy | Self::BootstrapConfig | Self::Command,
                    KeyPurpose::PolicySigning
                )
                | (
                    Self::Unlock | Self::Release | Self::Recovery,
                    KeyPurpose::UnlockToken
                )
                | (Self::Update, KeyPurpose::UpdateSigning)
                | (Self::Catalogue | Self::Baseline, KeyPurpose::ContentSigning)
        )
    }

    /// The signed message: the prefix followed by `payload`.
    pub(crate) fn message(self, payload: &[u8]) -> Vec<u8> {
        let prefix = self.prefix();
        let mut message = Vec::with_capacity(prefix.len().saturating_add(payload.len()));
        message.extend_from_slice(prefix);
        message.extend_from_slice(payload);
        message
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}
