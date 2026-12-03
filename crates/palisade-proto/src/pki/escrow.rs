//! Forward-secret P-384 ECDH + HKDF-SHA384 + AES-256-GCM escrow for device-generated offline daily-code secrets (#222, #223).

#![forbid(unsafe_code)]

use std::fmt;

use zeroize::Zeroizing;

use crate::events::Sha256Hex;

use super::crypto::{self, AeadKey, EcdhP384Ephemeral, NONCE_LEN, P384_POINT_LEN, TAG_LEN};
use super::daily_code::{DEVICE_SECRET_LEN, DeviceSecret};

/// Wire format version for [`EscrowSealed`].
pub const FORMAT_VERSION: u8 = 1;
/// Length of an escrow session key identifier in bytes.
pub const KEY_ID_LEN: usize = 16;
/// Length of a sealed device secret ciphertext (`nonce:12 || secret:32 || tag:16`).
pub const CIPHERTEXT_LEN: usize = NONCE_LEN + DEVICE_SECRET_LEN + TAG_LEN;

const HKDF_SALT: &[u8] = b"palisade-device-escrow-v1";
const AAD_DOMAIN: &[u8] = b"palisade-device-escrow-v1\0";

/// Why sealing or opening an escrowed device secret failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscrowError {
    /// Random generation, key agreement, or AEAD failed.
    Crypto(&'static str),
    /// Public point, key ID, or ciphertext failed length/format checks.
    Malformed(&'static str),
    /// AEAD authentication failed.
    Authentication,
}

crate::impl_display_error!(EscrowError {
    Self::Crypto(msg) => "escrow cryptographic failure: {msg}",
    Self::Malformed(msg) => "malformed escrow payload: {msg}",
    Self::Authentication => "escrowed device secret did not authenticate for this device",
});

/// Server-side single-use P-384 ECDH escrow session.
pub struct EscrowSession {
    key_id: [u8; KEY_ID_LEN],
    keypair: EcdhP384Ephemeral,
}

impl fmt::Debug for EscrowSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EscrowSession")
            .field("key_id_len", &self.key_id.len())
            .finish_non_exhaustive()
    }
}

/// Public portion of an [`EscrowSession`] sent to the enrolling device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscrowOffer {
    /// Random 16-byte single-use identifier for this escrow key.
    pub key_id: [u8; KEY_ID_LEN],
    /// Server's uncompressed P-384 public point (`0x04 || x:48 || y:48`).
    pub public_point: [u8; P384_POINT_LEN],
}

/// Device-sealed offline secret transmitted inside `EnrolPayload`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscrowSealed {
    /// Escrow key identifier echoed from [`EscrowOffer::key_id`].
    pub key_id: [u8; KEY_ID_LEN],
    /// Device's ephemeral uncompressed P-384 public point.
    pub ephemeral_point: [u8; P384_POINT_LEN],
    /// AES-256-GCM ciphertext (`nonce:12 || ciphertext:32 || tag:16`).
    pub ciphertext: Vec<u8>,
}

fn build_aad(key_id: &[u8; KEY_ID_LEN], device_spki_sha256: &Sha256Hex) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + KEY_ID_LEN + 32);
    aad.extend_from_slice(AAD_DOMAIN);
    aad.extend_from_slice(key_id);
    aad.extend_from_slice(device_spki_sha256.as_bytes());
    aad
}

fn derive_aead(
    kp: EcdhP384Ephemeral,
    peer_pub: &[u8; P384_POINT_LEN],
    key_id: &[u8; KEY_ID_LEN],
    eph_pub: &[u8; P384_POINT_LEN],
    srv_pub: &[u8; P384_POINT_LEN],
    device_spki_sha256: &Sha256Hex,
) -> Result<AeadKey, EscrowError> {
    let info: [&[u8]; 4] = [key_id, eph_pub, srv_pub, device_spki_sha256.as_bytes()];
    let kek = kp
        .agree_and_derive_aes256(peer_pub, HKDF_SALT, &info)
        .map_err(|e| EscrowError::Crypto(e.0))?;
    AeadKey::new(&kek).map_err(|e| EscrowError::Crypto(e.0))
}

impl EscrowSession {
    /// Creates a fresh single-use server escrow session.
    pub fn generate() -> Result<Self, EscrowError> {
        let mut key_id = [0u8; KEY_ID_LEN];
        crypto::random(&mut key_id).map_err(|e| EscrowError::Crypto(e.0))?;
        Ok(Self {
            key_id,
            keypair: EcdhP384Ephemeral::generate().map_err(|e| EscrowError::Crypto(e.0))?,
        })
    }

    /// Public offer sent to the enrolling device.
    #[must_use]
    pub fn offer(&self) -> EscrowOffer {
        EscrowOffer {
            key_id: self.key_id,
            public_point: *self.keypair.public_point(),
        }
    }

    /// Consumes this single-use session to decrypt a device-generated secret.
    pub fn open(
        self,
        device_spki_sha256: &Sha256Hex,
        sealed: &EscrowSealed,
    ) -> Result<DeviceSecret, EscrowError> {
        if sealed.key_id != self.key_id {
            return Err(EscrowError::Malformed("escrow key_id mismatch"));
        }
        if sealed.ciphertext.len() != CIPHERTEXT_LEN {
            return Err(EscrowError::Malformed(
                "unexpected escrow ciphertext length",
            ));
        }
        let srv_pub = *self.keypair.public_point();
        let aead = derive_aead(
            self.keypair,
            &sealed.ephemeral_point,
            &self.key_id,
            &sealed.ephemeral_point,
            &srv_pub,
            device_spki_sha256,
        )?;
        let plain = Zeroizing::new(
            aead.open(
                &build_aad(&self.key_id, device_spki_sha256),
                &sealed.ciphertext,
            )
            .ok_or(EscrowError::Authentication)?,
        );
        let arr: [u8; DEVICE_SECRET_LEN] = plain
            .as_slice()
            .try_into()
            .map_err(|_| EscrowError::Authentication)?;
        Ok(DeviceSecret::from_bytes(arr))
    }
}

/// Seals a device-generated [`DeviceSecret`] to the server's [`EscrowOffer`].
pub fn seal_device_secret(
    offer: &EscrowOffer,
    device_spki_sha256: &Sha256Hex,
    secret: &DeviceSecret,
) -> Result<EscrowSealed, EscrowError> {
    if offer.public_point.first() != Some(&0x04) {
        return Err(EscrowError::Malformed("invalid server escrow public point"));
    }
    let eph = EcdhP384Ephemeral::generate().map_err(|e| EscrowError::Crypto(e.0))?;
    let ephemeral_point = *eph.public_point();
    let aead = derive_aead(
        eph,
        &offer.public_point,
        &offer.key_id,
        &ephemeral_point,
        &offer.public_point,
        device_spki_sha256,
    )?;
    let ciphertext = aead
        .seal(
            &build_aad(&offer.key_id, device_spki_sha256),
            secret.as_bytes(),
        )
        .map_err(|e| EscrowError::Crypto(e.0))?;
    Ok(EscrowSealed {
        key_id: offer.key_id,
        ephemeral_point,
        ciphertext,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escrow_round_trip_device_binding_and_tamper_rejection() {
        let session = EscrowSession::generate().unwrap();
        let (device_a, device_b) = (
            Sha256Hex::from_bytes([0x11; 32]),
            Sha256Hex::from_bytes([0x22; 32]),
        );
        let secret = DeviceSecret::generate().unwrap();
        let sealed = seal_device_secret(&session.offer(), &device_a, &secret).unwrap();
        assert!(
            sealed.ciphertext.len() == CIPHERTEXT_LEN
                && sealed.ciphertext.as_slice() != secret.as_bytes()
        );
        assert!(
            EscrowSession::generate()
                .unwrap()
                .open(&device_b, &sealed)
                .is_err()
        );
        assert_eq!(
            session.open(&device_a, &sealed).unwrap().as_bytes(),
            secret.as_bytes()
        );

        let s2 = EscrowSession::generate().unwrap();
        let sealed2 = seal_device_secret(&s2.offer(), &device_a, &secret).unwrap();
        assert_eq!(
            s2.open(&device_b, &sealed2).unwrap_err(),
            EscrowError::Authentication
        );

        let s3 = EscrowSession::generate().unwrap();
        let mut bad = seal_device_secret(&s3.offer(), &device_a, &secret).unwrap();
        if let Some(first) = bad.ciphertext.first_mut() {
            *first ^= 0xff;
        }
        assert_eq!(
            s3.open(&device_a, &bad).unwrap_err(),
            EscrowError::Authentication
        );
    }
}
