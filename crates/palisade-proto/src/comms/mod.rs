//! Agent-server messages (#223, #62): enrolment, check-in and policy fetch.
//!
//! The enrolled device uses gRPC over HTTP/2 for check-in, full and delta
//! policy fetch, event and inventory upload, and push notifications (ADR 0015).
//! The `grpc` feature provides the generated AgentService bindings and validates
//! protobuf field numbers before decoding. The HTTPS fallback and the other
//! enrolment and repository endpoints use the bounded JSON messages below.
//!
//! Every request and response type rejects unknown fields and bounds every
//! string and list, because the server parses requests from the network
//! and the agent parses responses from it. Binary values (DER, envelopes,
//! signatures) are standard base64 with padding.
//!
//! # Enrolment
//!
//! ```text
//! agent                                              server
//!   | POST /v1/enrol  (TLS, server pinned, no client certificate)
//!   |   EnrolRequest { payload, signature }   ------>  checks the code, the
//!   |     payload = JSON EnrolPayload                   source, the rate,
//!   |     signature = device key over                   and the proof of
//!   |       "palisade-enrol-v1\0" ‖ payload             possession
//!   |   <------ EnrolResponse { device cert chain, device ID, tenant,
//!   |                           root key, signed trust set, check-in URL }
//!   | then every request over mTLS with the device certificate
//! ```
//!
//! The payload is signed as the exact bytes sent, so there is no canonical
//! JSON to agree on: the server verifies the signature over the bytes it
//! received, then parses them. The payload carries a fresh nonce and its
//! creation time, so a captured request cannot be replayed once the server
//! has seen its nonce or after [`ENROL_MAX_AGE`].
//!
//! # The CA pin
//!
//! The agent is installed with one pin: the SHA-256 of the root CA's
//! `SubjectPublicKeyInfo` (`PALISADE_CA_PIN=sha256/<hex>`). The server's TLS
//! chain ends in that root, so the agent authenticates the server against
//! the pin before it sends the registration code; there is no trust on
//! first use. The same root key signs the trust sets the agent accepts
//! afterwards, whose server pins then take over for TLS.
//!
//! The enrolment endpoint is on the server's admin listener, which asks for
//! no client certificate. The agent listener stays mTLS only, and the reply
//! names its URL in `checkin_url`.
//!
//! # Check-in
//!
//! `POST /v1/checkin` over mTLS. The device is identified by its
//! certificate only (ADR 0016: the scope comes from the authenticated
//! principal, never from the body). The reply names the desired policy
//! version and trust version, the server time for skew detection, and the
//! next interval. When the agent is behind, it fetches the signed bundle
//! envelope with `GET /v1/policy` and the signed trust set with
//! `GET /v1/trust`, and checks both itself: neither is trusted because of
//! the transport (ADR 0015).
//!
//! # Event upload
//!
//! `POST /v1/events` over mTLS carries a batch of canonical events, and the
//! reply names the highest sequence number the server handled
//! ([`ingest`]).
//! # File repository
//!
//! [`repo`]: identities uploaded once per content hash, and file contents
//! the server asks for with a [`repo::Command`] in the check-in reply
//! (#64).

pub mod code;
pub mod commands;
pub mod compression;
#[cfg(feature = "grpc")]
mod strict;
/// Generated agent gRPC service and protobuf wire messages (ADR 0015).
#[cfg(feature = "grpc")]
#[allow(
    missing_docs,
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    clippy::unwrap_used
)]
pub mod grpc {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/grpc/palisade.agent.v1.rs"
    ));
}
/// Generated `fileid.v1` protobuf wire messages (`grpc/fileid.proto`, #55/#62).
#[cfg(feature = "local-ipc")]
#[allow(
    missing_docs,
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    clippy::unwrap_used
)]
pub mod fileid_pb {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/grpc/palisade.fileid.v1.rs"
    ));
}

pub mod health;
pub mod http;
pub mod ingest;
pub mod inventory;
pub mod proxy;
pub mod repo;

#[cfg(test)]
mod tests;

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::events::{
    BoundedVec, DnsName, HostId, IpAddress, Name, Sha256Hex, TenantId, Text, Timestamp, Uuid7,
};

/// The enrolment endpoint (POST, TLS without a client certificate).
pub const PATH_ENROL: &str = "/v1/enrol";
/// Single-use P-384 ECDH escrow public key endpoint for device-generated
/// offline daily-code secrets (GET, TLS without a client certificate) (#222, #223).
pub const PATH_ESCROW_KEY: &str = "/v1/enrol/escrow-key";
/// Expired-certificate grace-period re-enrolment endpoint (POST, TLS without
/// a client certificate; gated by `enrol.allow_reenrol_on_expiry`) (#223).
pub const PATH_REENROL: &str = "/v1/reenrol";
/// The certificate renewal endpoint (POST, mTLS) (#223, #224).
pub const PATH_RENEW: &str = "/v1/renew";
/// The check-in endpoint (POST, mTLS).
pub const PATH_CHECKIN: &str = "/v1/checkin";
/// The uninstall deregistration endpoint (POST, mTLS) (#57).
pub const PATH_DEREGISTER: &str = "/v1/deregister";
/// Revocation list endpoint for relays and mTLS peers (GET, mTLS) (#223).
pub const PATH_REVOCATIONS: &str = "/v1/revocations";

/// Optional image provenance on an authenticated check-in. Legacy servers
/// ignore the header and receive the same strict v1 JSON body.
pub const IMAGE_ORIGIN_HEADER: &str = "palisade-image-origin";

/// A clone's self-reported template. It grants no access to the template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageOrigin {
    /// The image was sealed before it had a server-assigned device ID.
    Unregistered,
    /// Device ID of the enrolled template.
    Template(crate::events::HostId),
}

impl std::fmt::Display for ImageOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unregistered => f.write_str("unregistered"),
            Self::Template(host) => host.0.fmt(f),
        }
    }
}

impl ImageOrigin {
    /// Parses the bounded, typed header or image marker.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        if value == "unregistered" {
            Some(Self::Unregistered)
        } else {
            value
                .parse()
                .ok()
                .map(|id| Self::Template(crate::events::HostId(id)))
        }
    }
}
/// The policy endpoint (GET, mTLS): the device's current signed bundle
/// envelope, as `application/octet-stream`.
pub const PATH_POLICY: &str = "/v1/policy";
/// The trust-set endpoint (GET, mTLS): the current signed trust set, as
/// `application/octet-stream`.
pub const PATH_TRUST: &str = "/v1/trust";
/// The per-rule hit-count report endpoint (POST, mTLS) (#63, #40).
pub const PATH_HITS: &str = "/v1/hits";
/// Largest rule hit-count report body accepted by the server, in bytes.
pub const MAX_HITS_BODY: usize = 2 << 20;

/// Most unlock-token revocation nonces carried in one check-in exchange (#222).
pub const MAX_UNLOCK_REVOCATIONS: usize = 64;

/// The longest an enrolment payload may have been created before the server
/// receives it, in seconds. Also how far in the future it may be dated.
pub const ENROL_MAX_AGE: i64 = 5 * 60;
/// The largest enrolment request body the server reads, in bytes.
pub const MAX_ENROL_BODY: usize = 16 * 1024;
/// The largest check-in request or response body, in bytes.
pub const MAX_CHECKIN_BODY: usize = 64 * 1024;
/// The largest deregister request or response body, in bytes.
pub const MAX_DEREGISTER_BODY: usize = 4 * 1024;
/// The largest enrolment response body the agent reads, in bytes: a short
/// chain plus a full trust set.
pub const MAX_ENROL_RESPONSE: usize = 256 * 1024;
/// The default check-in interval, in seconds (#62).
pub const DEFAULT_CHECKIN_INTERVAL_S: u32 = 60;
/// The shortest check-in interval, in seconds (#62).
pub const MIN_CHECKIN_INTERVAL_S: u32 = 10;
/// The longest check-in interval, in seconds (#62).
pub const MAX_CHECKIN_INTERVAL_S: u32 = 86_400;

/// Most certificates in a chain the server returns.
pub const MAX_CHAIN: usize = 4;
/// Largest DER certificate accepted, in bytes.
pub const MAX_CERT_DER: usize = 8 * 1024;
/// Most MAC or IP addresses reported.
pub const MAX_ADDRESSES: usize = 32;
/// Most detected Windows Server roles reported on enrolment or check-in (#68).
pub const MAX_SERVER_ROLES: usize = 16;

/// A Windows Server role detected on the host (#68).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerRole {
    /// Internet Information Services web server (`W3SVC` / `InetStp`).
    Iis,
    /// Relational database engine (`MSSQLSERVER` / SQL instance registry).
    SqlServer,
    /// Hyper-V virtualisation host (`vmms`).
    HyperV,
    /// File Server role (`FS-FileServer`, `DFSR`, or `SrmSvc`).
    FileServer,
    /// Remote Desktop Services (`TSAppCompat`, RD Connection Broker, or RD Gateway).
    Rds,
    /// Domain Name System server (`DNS`).
    Dns,
    /// Dynamic Host Configuration Protocol server (`DHCPServer`).
    Dhcp,
    /// Active Directory Domain Controller (`LanmanNT` / `NTDS`).
    DomainController,
}

impl ServerRole {
    /// Every supported server role in canonical order.
    pub const ALL: [Self; 8] = [
        Self::Iis,
        Self::SqlServer,
        Self::HyperV,
        Self::FileServer,
        Self::Rds,
        Self::Dns,
        Self::Dhcp,
        Self::DomainController,
    ];

    /// The canonical `snake_case` wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Iis => "iis",
            Self::SqlServer => "sql_server",
            Self::HyperV => "hyper_v",
            Self::FileServer => "file_server",
            Self::Rds => "rds",
            Self::Dns => "dns",
            Self::Dhcp => "dhcp",
            Self::DomainController => "domain_controller",
        }
    }
}

impl fmt::Display for ServerRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Bytes carried as standard base64 with padding, at most `MAX` bytes once
/// decoded.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Base64<const MAX: usize>(Vec<u8>);

impl<const MAX: usize> Base64<MAX> {
    /// Wraps bytes.
    ///
    /// # Errors
    ///
    /// [`WireError::TooLarge`] above `MAX` bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, WireError> {
        if bytes.len() > MAX {
            return Err(WireError::TooLarge);
        }
        Ok(Self(bytes))
    }

    /// The bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The bytes, owned.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl<const MAX: usize> fmt::Debug for Base64<MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Base64({} bytes)", self.0.len())
    }
}

impl<const MAX: usize> Serialize for Base64<MAX> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use base64::Engine as _;
        serializer.serialize_str(&base64::engine::general_purpose::STANDARD.encode(&self.0))
    }
}

impl<'de, const MAX: usize> Deserialize<'de> for Base64<MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use base64::Engine as _;
        use serde::de::Error as _;
        let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        // Four characters per three bytes: refuse oversized text before
        // decoding any of it.
        if text.len() > MAX.div_ceil(3).saturating_mul(4) {
            return Err(D::Error::custom(format!(
                "base64 of at most {MAX} bytes expected"
            )));
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(text.as_bytes())
            .map_err(|_| D::Error::custom("standard base64 with padding expected"))?;
        Self::new(bytes).map_err(|_| D::Error::custom(format!("at most {MAX} bytes expected")))
    }
}

/// How the device key is protected (#223 `key_protection`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyProtection {
    /// A non-exportable key in the TPM-backed key storage provider (#220).
    Hardware,
    /// A software key, protected at rest by the OS (machine-scope DPAPI on
    /// Windows), or a development key.
    Software,
}

/// What a device reports about itself at enrolment (#223). Every field but
/// the hostname, OS and agent version is optional.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceFacts {
    /// The computer name.
    pub hostname: Text<255>,
    /// The fully qualified domain name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fqdn: Option<DnsName>,
    /// The OS product and version, such as `Windows 11 Pro 24H2`.
    pub os: Name,
    /// The OS build number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_build: Option<Text<64>>,
    /// The CPU architecture, such as `x86_64` or `aarch64`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Text<32>>,
    /// The SMBIOS system UUID, used for clone detection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smbios_uuid: Option<Text<64>>,
    /// The system serial number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<Text<128>>,
    /// MAC addresses, as `aa:bb:cc:dd:ee:ff`.
    #[serde(default, skip_serializing_if = "BoundedVec::is_empty")]
    pub macs: BoundedVec<Text<17>, MAX_ADDRESSES>,
    /// The AD domain or workgroup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<Text<255>>,
    /// The agent's version.
    pub agent_version: Text<64>,
    /// Detected Windows Server roles (#68). Left out when empty.
    #[serde(default, skip_serializing_if = "BoundedVec::is_empty")]
    pub server_roles: BoundedVec<ServerRole, MAX_SERVER_ROLES>,
}

/// Single-use P-384 ECDH escrow offer returned by `GET /v1/enrol/escrow-key`
/// (#222, #223).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscrowKeyResponse {
    /// Random 16-byte single-use escrow key identifier.
    pub key_id: Base64<{ crate::pki::escrow::KEY_ID_LEN }>,
    /// Server's ephemeral uncompressed P-384 public point (97 bytes).
    pub public_key: Base64<97>,
    /// Expiry timestamp of this single-use escrow key.
    pub expires_at: Timestamp,
}

/// Device-generated 256-bit offline daily-code secret sealed to the server's
/// escrow key (#222 Mechanism C, #223).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscrowedSecret {
    /// Escrow key identifier returned by `GET /v1/enrol/escrow-key`.
    pub key_id: Base64<{ crate::pki::escrow::KEY_ID_LEN }>,
    /// Device's ephemeral uncompressed P-384 public point (97 bytes).
    pub ephemeral_key: Base64<97>,
    /// AES-256-GCM ciphertext (`nonce:12 || ciphertext:32 || tag:16`).
    pub ciphertext: Base64<{ crate::pki::escrow::CIPHERTEXT_LEN }>,
}

/// The signed part of an enrolment request. It travels as the exact JSON
/// bytes the device key signed ([`EnrolRequest::payload`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolPayload {
    /// The registration code, as typed or as installed ([`code`]).
    pub code: Text<64>,
    /// The device key's DER `SubjectPublicKeyInfo`. The certificate the
    /// server issues certifies exactly this key.
    pub public_key: Base64<{ crate::pki::key::MAX_SPKI_LEN }>,
    /// How the key is protected.
    pub key_protection: KeyProtection,
    /// A fresh random value, so each request is unique.
    pub nonce: Base64<32>,
    /// When the device made this request, by its own clock.
    pub created_at: Timestamp,
    /// What the device reports about itself.
    pub facts: DeviceFacts,
    /// Optional device-generated 256-bit offline daily-code secret sealed to
    /// the server's escrow key (#222 Mechanism C, #223).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escrowed_secret: Option<EscrowedSecret>,
}

/// `POST /v1/enrol`: the enrolment request (#223).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolRequest {
    /// The JSON of an [`EnrolPayload`], exactly as signed.
    pub payload: Base64<8192>,
    /// The device key's proof of possession: its `r ‖ s` ECDSA P-384
    /// signature over `palisade-enrol-v1\0` followed by `payload`.
    pub signature: Base64<96>,
}

impl EnrolRequest {
    /// Builds a request: encodes `payload` as JSON and signs those bytes
    /// with `key`.
    ///
    /// # Errors
    ///
    /// [`WireError::TooLarge`] if the payload is too long, and
    /// [`WireError::Sign`] if signing fails.
    pub fn sign<K: crate::pki::leaf_key::DeviceSigner + ?Sized>(
        payload: &EnrolPayload,
        key: &K,
    ) -> Result<Self, WireError> {
        let bytes = serde_json::to_vec(payload).map_err(|_| WireError::Encode)?;
        let signature = key.sign_enrolment(&bytes).map_err(WireError::Sign)?;
        Ok(Self {
            payload: Base64::new(bytes)?,
            signature: Base64::new(signature)?,
        })
    }

    /// Checks the proof of possession, then parses the payload. The
    /// signature is checked over the bytes received, before they are
    /// parsed.
    ///
    /// # Errors
    ///
    /// [`WireError::Malformed`] if the payload is not an [`EnrolPayload`] or
    /// its key is not a P-384 key in the accepted encoding, and
    /// [`WireError::BadProof`] if the signature does not verify.
    pub fn open(&self) -> Result<(EnrolPayload, crate::pki::PublicKey), WireError> {
        // The key has to come out of the payload before the signature can
        // be checked, so the payload is parsed first, but nothing in it is
        // acted on until the signature over the same bytes verifies.
        let payload: EnrolPayload =
            serde_json::from_slice(self.payload.as_bytes()).map_err(|_| WireError::Malformed)?;
        let key = crate::pki::PublicKey::from_spki_der(payload.public_key.as_bytes())
            .map_err(|_| WireError::Malformed)?;
        if key.key_type() != crate::pki::KeyType::P384 {
            return Err(WireError::Malformed);
        }
        crate::pki::leaf_key::verify_enrolment(
            &key,
            self.payload.as_bytes(),
            self.signature.as_bytes(),
        )
        .map_err(|_| WireError::BadProof)?;
        Ok((payload, key))
    }
}

/// Opt in to the group policy reference on a pinned enrolment connection.
pub const ENROL_POLICY_HEADER: &str = "palisade-enrol-policy";

/// Current canonical policy for the group assigned in the same enrolment response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyHead {
    /// Published version, monotonic within this tenant and group.
    pub version: u64,
    /// SHA-256 of the canonical signed payload.
    pub bundle_hash: Sha256Hex,
}

/// The reply to a successful enrolment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolResponse {
    /// Present only for clients that request the current group policy reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_head: Option<PolicyHead>,
    /// The ID the server assigned to this device: the certificate's common
    /// name.
    pub device_id: HostId,
    /// The tenant the code enrolled it into.
    pub tenant_id: TenantId,
    /// The group the code enrolled it into.
    pub group_id: Uuid7,
    /// The device certificate first, then the issuing CA, DER.
    pub chain: BoundedVec<Base64<MAX_CERT_DER>, MAX_CHAIN>,
    /// The root CA's DER `SubjectPublicKeyInfo`. The agent checks that its
    /// SHA-256 is the CA pin it was installed with, then pins it as the key
    /// that signs trust sets ([`crate::pki::TrustAnchor`]). A key whose hash
    /// does not match is refused, so the server cannot choose the root.
    pub root_key: Base64<{ crate::pki::key::MAX_SPKI_LEN }>,
    /// The current signed trust set ([`crate::pki::SignedTrustSet`]).
    pub trust_set: Base64<{ crate::pki::trust_set::MAX_ENVELOPE_LEN }>,
    /// Where to check in, if not the URL enrolment used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkin_url: Option<Text<2048>>,
    /// Per-device 256-bit offline daily-code secret (#222 Mechanism C), when
    /// provisioned by the server at enrolment. The agent seals it in protected
    /// storage and never logs it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_code_secret: Option<Base64<32>>,
}

/// The signed part of a certificate renewal request (`POST /v1/renew`,
/// #223, #224). Travels as the exact JSON bytes signed by the new device key
/// ([`RenewRequest::payload`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewPayload {
    /// The new device key's DER `SubjectPublicKeyInfo`.
    pub public_key: Base64<{ crate::pki::key::MAX_SPKI_LEN }>,
    /// How the new key is protected.
    pub key_protection: KeyProtection,
    /// A fresh random value so each renewal request is single-use.
    pub nonce: Base64<32>,
    /// When the device made this request, by its own clock.
    pub created_at: Timestamp,
}

/// `POST /v1/renew`: device certificate renewal over mTLS (#223, #224).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewRequest {
    /// The JSON of a [`RenewPayload`], exactly as signed.
    pub payload: Base64<4096>,
    /// The new device key's proof of possession: its `r ‖ s` ECDSA P-384
    /// signature over `palisade-renew-v1\0` followed by `payload`.
    pub signature: Base64<96>,
}

impl RenewRequest {
    /// Builds a renewal request: encodes `payload` as JSON and signs those
    /// bytes with `key`.
    ///
    /// # Errors
    ///
    /// [`WireError::TooLarge`] if the payload exceeds 4 KiB,
    /// [`WireError::Encode`] if JSON serialisation fails, and
    /// [`WireError::Sign`] if signing fails.
    pub fn sign<K: crate::pki::leaf_key::DeviceSigner + ?Sized>(
        payload: &RenewPayload,
        key: &K,
    ) -> Result<Self, WireError> {
        let bytes = serde_json::to_vec(payload).map_err(|_| WireError::Encode)?;
        let signature = key.sign_renewal(&bytes).map_err(WireError::Sign)?;
        Ok(Self {
            payload: Base64::new(bytes)?,
            signature: Base64::new(signature)?,
        })
    }

    /// Checks the proof of possession over the received payload bytes, then
    /// returns the parsed payload and new public key.
    ///
    /// # Errors
    ///
    /// [`WireError::Malformed`] if the payload is not a [`RenewPayload`] or
    /// its key is not an accepted P-384 key, and [`WireError::BadProof`] if
    /// the signature does not verify.
    pub fn open(&self) -> Result<(RenewPayload, crate::pki::PublicKey), WireError> {
        let payload: RenewPayload =
            serde_json::from_slice(self.payload.as_bytes()).map_err(|_| WireError::Malformed)?;
        let key = crate::pki::PublicKey::from_spki_der(payload.public_key.as_bytes())
            .map_err(|_| WireError::Malformed)?;
        if key.key_type() != crate::pki::KeyType::P384 {
            return Err(WireError::Malformed);
        }
        crate::pki::leaf_key::verify_renewal(
            &key,
            self.payload.as_bytes(),
            self.signature.as_bytes(),
        )
        .map_err(|_| WireError::BadProof)?;
        Ok((payload, key))
    }
}

/// The reply to a successful certificate renewal (`POST /v1/renew`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewResponse {
    /// The freshly issued device certificate first, then the issuing CA, DER.
    pub chain: BoundedVec<Base64<MAX_CERT_DER>, MAX_CHAIN>,
    /// Optional refreshed signed trust set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_set: Option<Base64<{ crate::pki::trust_set::MAX_ENVELOPE_LEN }>>,
}

/// The signed part of an expired-certificate grace re-enrolment request
/// (`POST /v1/reenrol`, #223 `enrol.allow_reenrol_on_expiry`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReenrolPayload {
    /// The enrolled device ID whose certificate expired.
    pub device_id: HostId,
    /// Serial number bytes of the expired certificate.
    pub expired_serial: Base64<32>,
    /// Public key (DER SPKI) of the expired device key.
    pub previous_public_key: Base64<{ crate::pki::key::MAX_SPKI_LEN }>,
    /// Public key (DER SPKI) of the replacement device key.
    pub public_key: Base64<{ crate::pki::key::MAX_SPKI_LEN }>,
    /// How the replacement key is protected.
    pub key_protection: KeyProtection,
    /// Single-use replay nonce.
    pub nonce: Base64<32>,
    /// When the device constructed this request.
    pub created_at: Timestamp,
}

/// `POST /v1/reenrol`: expired-certificate grace-period re-enrolment (#223).
///
/// Proves possession of both the replacement key (`signature`) and the expired
/// device key (`previous_signature`) over the exact payload bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReenrolRequest {
    /// The JSON of a [`ReenrolPayload`], exactly as signed.
    pub payload: Base64<4096>,
    /// Proof of possession of the replacement key (`palisade-renew-v1\0 || payload`).
    pub signature: Base64<96>,
    /// Proof of possession of the expired device key (`palisade-enrol-v1\0 || payload`).
    pub previous_signature: Base64<96>,
}

impl ReenrolRequest {
    /// Builds and dual-signs a grace-period re-enrolment request.
    ///
    /// # Errors
    ///
    /// [`WireError::TooLarge`], [`WireError::Encode`] or [`WireError::Sign`].
    pub fn sign<
        K1: crate::pki::leaf_key::DeviceSigner + ?Sized,
        K2: crate::pki::leaf_key::DeviceSigner + ?Sized,
    >(
        payload: &ReenrolPayload,
        new_key: &K1,
        previous_key: &K2,
    ) -> Result<Self, WireError> {
        let bytes = serde_json::to_vec(payload).map_err(|_| WireError::Encode)?;
        let signature = new_key.sign_renewal(&bytes).map_err(WireError::Sign)?;
        let previous_signature = previous_key
            .sign_enrolment(&bytes)
            .map_err(WireError::Sign)?;
        Ok(Self {
            payload: Base64::new(bytes)?,
            signature: Base64::new(signature)?,
            previous_signature: Base64::new(previous_signature)?,
        })
    }

    /// Verifies both proofs of possession over the exact received payload
    /// bytes, returning `(payload, new_public_key, previous_public_key)`.
    ///
    /// # Errors
    ///
    /// [`WireError::Malformed`] or [`WireError::BadProof`].
    pub fn open(
        &self,
    ) -> Result<(ReenrolPayload, crate::pki::PublicKey, crate::pki::PublicKey), WireError> {
        let payload: ReenrolPayload =
            serde_json::from_slice(self.payload.as_bytes()).map_err(|_| WireError::Malformed)?;
        let new_key = crate::pki::PublicKey::from_spki_der(payload.public_key.as_bytes())
            .map_err(|_| WireError::Malformed)?;
        let prev_key = crate::pki::PublicKey::from_spki_der(payload.previous_public_key.as_bytes())
            .map_err(|_| WireError::Malformed)?;
        if new_key.key_type() != crate::pki::KeyType::P384
            || prev_key.key_type() != crate::pki::KeyType::P384
        {
            return Err(WireError::Malformed);
        }
        crate::pki::leaf_key::verify_renewal(
            &new_key,
            self.payload.as_bytes(),
            self.signature.as_bytes(),
        )
        .map_err(|_| WireError::BadProof)?;
        crate::pki::leaf_key::verify_enrolment(
            &prev_key,
            self.payload.as_bytes(),
            self.previous_signature.as_bytes(),
        )
        .map_err(|_| WireError::BadProof)?;
        Ok((payload, new_key, prev_key))
    }
}

/// One revoked device certificate entry synced to relays (#223).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokedSerialEntry {
    /// Device ID that owned the revoked certificate.
    pub device_id: HostId,
    /// Lowercase hex certificate serial number.
    pub serial_hex: Text<64>,
    /// When the revocation took effect.
    pub revoked_at: Timestamp,
}

/// Maximum revoked serial entries carried in one revocation list snapshot.
pub const MAX_REVOCATION_ENTRIES: usize = 4096;
/// Maximum DER CRL size carried in a revocation sync response (256 KiB).
pub const MAX_CRL_DER: usize = 256 * 1024;

/// `GET /v1/revocations`: revocation list snapshot pushed/synced to relays
/// every check-in (#223).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationListResponse {
    /// Monotonic CRL/revocation version number.
    pub version: u64,
    /// When this revocation list was generated.
    pub issued_at: Timestamp,
    /// Next expected update time.
    pub next_update: Timestamp,
    /// Signed X.509 DER CRL issued by the issuing CA.
    pub crl_der: Base64<MAX_CRL_DER>,
    /// Machine-readable revoked serial entries for immediate relay deny-listing.
    pub revoked: BoundedVec<RevokedSerialEntry, MAX_REVOCATION_ENTRIES>,
}

/// A health summary sent with each check-in (#67 refines it).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthSummary {
    /// Every subsystem is healthy.
    Healthy,
    /// Something is degraded.
    Degraded,
    /// Something critical has failed.
    Unhealthy,
}

/// Cache diagnostics for the policy actually in force (#61).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalPolicyStatus {
    /// Outstanding version advertised by the authenticated server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_version: Option<u64>,
    /// Last bundle rejected since startup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_rejection: Option<crate::policy_bundle::Rejection>,
    /// Whether the running bundle exceeded either freshness limit.
    pub stale: bool,
    /// Hashes of sections in the installed bundle. Built-in policies omit these.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sections: Option<PolicySectionHashes>,
}

/// Hashes of the canonical sections the agent loaded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySectionHashes {
    /// Compiled policy document.
    pub document: Sha256Hex,
    /// Inlined library contents.
    pub libraries: Sha256Hex,
    /// Policy source revisions.
    pub source_revisions: Sha256Hex,
    /// Signed metadata digest covering governance records.
    pub metadata_digest: Sha256Hex,
}

/// `POST /v1/checkin`: the agent's periodic report (#62).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckIn {
    /// The agent's version.
    pub agent_version: Text<64>,
    /// The OS build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_build: Option<Text<64>>,
    /// Seconds since the agent started.
    pub uptime_s: u64,
    /// The running policy's version, if a bundle is loaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<u64>,
    /// The running bundle's SHA-256 (#225), if a bundle is loaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_hash: Option<Sha256Hex>,
    /// Effective signature policy after the dev/group gate. Older agents omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_mode: Option<crate::policy_bundle::SignatureMode>,
    /// Local cache diagnostics from an agent which supports them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_status: Option<LocalPolicyStatus>,
    /// The trust version the agent holds, 0 before its first trust set.
    pub trust_version: u64,
    /// The health summary.
    pub health: HealthSummary,
    /// The device's IP addresses.
    #[serde(default, skip_serializing_if = "BoundedVec::is_empty")]
    pub ips: BoundedVec<IpAddress, MAX_ADDRESSES>,
    /// The enforcement mode the device applies (#69). An older agent
    /// leaves it out, and the server accepts that. A server built before
    /// this field refuses a check-in that has it (`deny_unknown_fields`),
    /// so, as for events, the server is upgraded before the agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ModeReport>,
    /// How many more [`repo::Command::RequestIdentity`] commands the agent
    /// can hold now. The server sends no more than this and keeps the rest
    /// queued, so a request it has taken off its queue is never dropped by
    /// a full agent. `None` sets no limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_room: Option<u32>,
    /// The health report behind [`Self::health`] (#67). Optional, so a
    /// check-in without it reads as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<health::HealthDetail>,
    /// Monotonic version of [`Self::detail`] when sending a full health
    /// snapshot, anchoring subsequent [`Self::health_delta`] updates (#67).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_version: Option<u64>,
    /// Compact delta-only health update sent instead of [`Self::detail`] after
    /// the first full check-in (#67).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_delta: Option<health::HealthDelta>,
    /// 16-byte unlock token nonces whose revocation this device has recorded
    /// in its protected tamper state and is confirming back to the server
    /// (#222). Left out when empty.
    #[serde(default, skip_serializing_if = "BoundedVec::is_empty")]
    pub confirmed_unlock_revocations: BoundedVec<Base64<16>, MAX_UNLOCK_REVOCATIONS>,
    /// CPU architecture of the checking-in agent, used to match staged update
    /// rollouts (#66). Set only by agents capable of handling
    /// [`CheckInResponse::update_offer`] and reporting [`Self::update_report`];
    /// leaving it `None` prevents the server from reserving rollout capacity for
    /// devices that cannot act on an offer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<crate::update::Arch>,
    /// Agent self-update progress or completion report (#66). Left out when
    /// no update status is being reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_report: Option<crate::update::UpdateReport>,
    /// Current SMBIOS system UUID, used for clone/duplicate detection (#223).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smbios_uuid: Option<Text<64>>,
    /// Current MAC addresses, used for clone/duplicate detection (#223).
    #[serde(default, skip_serializing_if = "BoundedVec::is_empty")]
    pub macs: BoundedVec<Text<17>, MAX_ADDRESSES>,
    /// Confirmation of a remote CLI lockout reset command applied locally (#222
    /// mechanism D). Left out when none is being confirmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_cli_lockout_reset: Option<Uuid7>,
    /// 16-byte nonce of a signed device-release command verified and persisted
    /// locally (#222 unmanaged uninstall). Left out when none is being confirmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_release_nonce: Option<Base64<16>>,
    /// Detected Windows Server roles (#68). Left out when empty.
    #[serde(default, skip_serializing_if = "BoundedVec::is_empty")]
    pub server_roles: BoundedVec<ServerRole, MAX_SERVER_ROLES>,
}

/// Check-in response header / gRPC metadata advertising class-default reports.
pub const CLASS_MODES_HEADER: &str = "palisade-class-modes";
/// Supported class-default report format.
pub const CLASS_MODES_VERSION: &str = "1";

/// Default evaluated mode of one object class before any object-specific inputs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassMode {
    /// Class, including the precise script kind.
    pub object_type: palisade_core::ObjectType,
    /// Resolved default outside rule matches, logon grace and boot exceptions.
    pub mode: crate::events::Mode,
}

/// The class defaults and installed bundle from one agent snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassDefaults {
    /// Running policy version.
    pub policy_version: u64,
    /// Digest of that same running bundle.
    pub bundle_hash: Sha256Hex,
    /// Next scheduled time to reassess the sampled base mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_change_at: Option<Timestamp>,
    /// At most one entry per known object type. Missing classes are unknown.
    pub modes: BoundedVec<ClassMode, { palisade_core::ObjectType::ALL.len() }>,
}

/// The enforcement mode a device reports at check-in (#69), so device
/// lists, health and evidence show Audit and Learning hosts as not
/// effective.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModeReport {
    /// The device's base mode now: the policy's `mode`, or its time box's
    /// mode while the box is in force.
    pub mode: crate::events::Mode,
    /// The protection status, which accounts for per-type modes, override
    /// sessions and lockdown.
    pub status: palisade_policy::mode::ProtectionStatus,
    /// When the time box in force ends, if one is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<Timestamp>,
    /// The policy has a time box that is not in force because the agent
    /// has no trusted time yet, so it applies the policy's stricter mode.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub time_box_held: bool,
    /// Device-wide evaluation defaults for the installed bundle, when negotiated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_defaults: Option<ClassDefaults>,
}

/// The reply to a check-in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckInResponse {
    /// The server's time, for clock-skew detection (#62: a skew over five
    /// minutes raises a health alert).
    pub server_time: Timestamp,
    /// The policy version the device should run. `None` while no bundle is
    /// published for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<u64>,
    /// The SHA-256 of that bundle, so the agent can tell a re-signed bundle
    /// from the one it runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_hash: Option<Sha256Hex>,
    /// The current trust version.
    pub trust_version: u64,
    /// Seconds until the next check-in, clamped by the agent to
    /// [`MIN_CHECKIN_INTERVAL_S`]..=[`MAX_CHECKIN_INTERVAL_S`].
    pub next_checkin_s: u32,
    /// Commands for the device (#64). Left out when there are none, so an
    /// agent that predates commands still reads every reply without one.
    #[serde(default, skip_serializing_if = "BoundedVec::is_empty")]
    pub commands: BoundedVec<repo::Command, { repo::MAX_COMMANDS }>,
    /// 16-byte unlock token nonces revoked on the server awaiting check-in
    /// confirmation by this device (#222). Left out when empty.
    #[serde(default, skip_serializing_if = "BoundedVec::is_empty")]
    pub revoked_unlock_nonces: BoundedVec<Base64<16>, MAX_UNLOCK_REVOCATIONS>,
    /// Staged agent update offer when a rollout targets this device (#66).
    /// Left out when no update is offered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_offer: Option<crate::update::UpdateOffer>,
    /// Monotonic certificate revocation list version for relay sync (#223).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub revocation_version: u64,
    /// Whether this device is currently quarantined and receiving lockdown
    /// policy only (#223).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub quarantined: bool,
    /// Remote administrator command clearing local CLI password lockout (#222
    /// mechanism D). Left out when no reset is pending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_lockout_reset_id: Option<Uuid7>,
    /// Server-signed binary [`crate::pki::unlock::ReleaseCommand`] releasing
    /// this device from management (#222 `uninstall.allow_without_token_when_unmanaged`).
    /// The agent verifies the signature against its trust set before accepting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_command: Option<Base64<{ crate::pki::unlock::MAX_RELEASE_LEN }>>,
    /// When `true`, the server asks the agent to send a full [`CheckIn::detail`]
    /// on the next check-in rather than a delta (for example after a server
    /// restart or delta version mismatch, #67).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub resync_health: bool,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

impl CheckInResponse {
    /// [`Self::next_checkin_s`] within the allowed range.
    #[must_use]
    pub fn interval_s(&self) -> u32 {
        self.next_checkin_s
            .clamp(MIN_CHECKIN_INTERVAL_S, MAX_CHECKIN_INTERVAL_S)
    }
}

/// Authenticated notice sent by an agent during an authorised uninstall (#57).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeregisterRequest {
    /// Why the device is deregistering (for example `"uninstall"`).
    pub reason: Name,
    /// Agent version reporting the deregistration.
    pub agent_version: Text<64>,
}

/// Server acknowledgement of a device deregistration (#57).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeregisterResponse {
    /// The deregistered device ID.
    pub device_id: HostId,
    /// Whether the device was already revoked.
    pub already_revoked: bool,
}

/// Why the server refused a request, in the problem document's `code`
/// member. The agent acts on these; it never relies on the free text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The code is unknown, revoked, expired or used up
    /// (`enrol.rejected.code`). The agent stops retrying until it is given
    /// a new code.
    CodeRejected,
    /// The source address is outside the register restrictions
    /// (`enrol.rejected.source`).
    SourceRejected,
    /// Too many requests (`enrol.rejected.ratelimit`). Retry after the
    /// `Retry-After` delay.
    RateLimited,
    /// The policy requires a hardware key (`enrol.rejected.hardware_key`).
    HardwareKeyRequired,
    /// The request is malformed, its proof of possession does not verify,
    /// it was replayed, or it is too old.
    BadRequest,
    /// The device certificate is unknown, revoked or does not match the
    /// device record. The agent must re-enrol.
    DeviceRejected,
    /// Expired-certificate re-enrolment is disabled by server policy
    /// (`enrol.allow_reenrol_on_expiry = false`) or the grace period elapsed.
    ReenrolDisabled,
    /// Nothing is published for this device yet.
    NotFound,
}

/// Errors building or opening a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireError {
    /// A value is longer than its bound.
    TooLarge,
    /// A message could not be encoded.
    Encode,
    /// A message is not valid.
    Malformed,
    /// The proof of possession does not verify.
    BadProof,
    /// The device key could not sign.
    Sign(crate::pki::SignerError),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("a value is longer than its bound"),
            Self::Encode => f.write_str("the message could not be encoded"),
            Self::Malformed => f.write_str("the message is malformed"),
            Self::BadProof => f.write_str("the proof of possession does not verify"),
            Self::Sign(e) => write!(f, "the device key could not sign: {e}"),
        }
    }
}

impl std::error::Error for WireError {}
