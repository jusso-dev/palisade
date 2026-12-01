//! Signed, compressed offline inventory. Version 1 is the eight-byte magic,
//! a 32-byte Ed25519 public key, a 64-byte signature and one zstd frame.
//! The signature covers the scan domain prefix and SHA-256 of that exact frame.
//! A pin is the full SHA-256 of the public key's DER SubjectPublicKeyInfo.

use super::{ImportError, Limits, Sha256Hex, check_size};
use crate::comms::compression;
use crate::pki::crypto::{self, PrivateKey, Rng};
use crate::pki::{Domain, KeyType, PublicKey, SignatureAlgorithm};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

pub(super) const MAGIC: &[u8; 8] = b"PALSCAN\x01";
const KEY_SIZE: usize = 32;
const SIG_SIZE: usize = 64;

// Streaming window budget, independent of total scan size.
const WINDOW: usize = 8 * 1024 * 1024;

/// A freshly signed scan and the public fingerprints its operator can carry separately.
pub struct Archive {
    /// Bytes to transfer.
    pub bytes: Vec<u8>,
    /// SHA-256 of the entire file.
    pub file_sha256: Sha256Hex,
    /// SHA-256 of the ephemeral public key's SubjectPublicKeyInfo.
    pub key_sha256: Sha256Hex,
}

/// Compresses and signs a scan document with a new in-memory Ed25519 key.
///
/// # Errors
///
/// Returns an error if the cleartext or wire upload exceeds the limit, or key generation fails.
pub fn pack(json: &[u8], limits: &Limits) -> Result<Archive, ImportError> {
    check_size(json, limits)?;
    let frame = compress_to_vec(json, CompressionLevel::Fastest);
    let size = (MAGIC.len() + KEY_SIZE + SIG_SIZE).saturating_add(frame.len());
    if size > limits.max_bytes {
        return Err(ImportError::TooLarge(size));
    }
    let rng = Rng::new();
    let secret = PrivateKey::generate(SignatureAlgorithm::Ed25519, &rng)
        .map_err(|e| ImportError::Format(e.0.into()))?;
    let public = PublicKey::from_raw(KeyType::Ed25519, secret.raw_public_key())
        .map_err(|e| ImportError::Format(e.to_string()))?;
    let signature = secret
        .sign(&rng, &Domain::OfflineScan.message(&crypto::sha256(&frame)))
        .map_err(|e| ImportError::Format(e.0.into()))?;
    let mut bytes = Vec::with_capacity(size);
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(public.raw());
    bytes.extend_from_slice(&signature);
    bytes.extend_from_slice(&frame);
    Ok(Archive {
        file_sha256: Sha256Hex::from_bytes(crypto::sha256(&bytes)),
        key_sha256: public.spki_sha256(),
        bytes,
    })
}

pub(super) fn open(
    bytes: &[u8],
    limits: &Limits,
    key_pin: Option<Sha256Hex>,
) -> Result<Vec<u8>, ImportError> {
    let (raw_key, rest) = bytes
        .strip_prefix(MAGIC.as_slice())
        .and_then(|body| body.split_at_checked(KEY_SIZE))
        .ok_or_else(|| ImportError::Format("expected a signed v1 scan archive".into()))?;
    let (signature, frame) = rest
        .split_at_checked(SIG_SIZE)
        .ok_or_else(|| ImportError::Format("truncated scan signature".into()))?;
    let key = PublicKey::from_raw(KeyType::Ed25519, raw_key)
        .map_err(|e| ImportError::Format(e.to_string()))?;
    if key_pin.is_some_and(|pin| pin != key.spki_sha256()) {
        return Err(ImportError::Format(
            "scan signing key differs from the supplied pin".into(),
        ));
    }
    if !key.verify(
        SignatureAlgorithm::Ed25519,
        Domain::OfflineScan,
        &crypto::sha256(frame),
        signature,
    ) {
        return Err(ImportError::Format("invalid scan signature".into()));
    }
    compression::decode_frame(frame, limits.max_bytes, WINDOW)
        .map_err(|e| ImportError::Format(format!("invalid scan compression: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::scan::{import, import_with_key};

    const JSON: &[u8] = br#"{"schema":"palisade.offline-scan.v1","scanned_at":"2026-11-24T00:00:00Z","device":{"name":"lab"},"entries":[]}"#;

    #[test]
    fn pin_requires_the_intended_archive_and_bytes() {
        let limits = Limits::DEFAULT;
        let archive = pack(JSON, &limits).unwrap();
        let other = pack(JSON, &limits).unwrap();
        assert_ne!(archive.key_sha256, other.key_sha256);
        assert_ne!(archive.file_sha256, other.file_sha256);
        let pin = Some(archive.key_sha256);
        let scan = import_with_key(&archive.bytes, limits, pin).unwrap();
        assert_eq!(scan, import(JSON, limits).unwrap());
        assert_eq!(scan, import(&archive.bytes, limits).unwrap());
        assert!(import_with_key(JSON, limits, pin).is_err());
        assert!(import_with_key(&other.bytes, limits, pin).is_err());
        for at in [
            0,
            MAGIC.len(),
            MAGIC.len() + KEY_SIZE,
            archive.bytes.len() - 1,
        ] {
            let mut damaged = archive.bytes.clone();
            *damaged.get_mut(at).unwrap() ^= 1;
            assert!(import(&damaged, limits).is_err());
        }
        assert!(import(archive.bytes.get(..MAGIC.len() + KEY_SIZE).unwrap(), limits).is_err());
    }

    #[test]
    fn limits_apply_to_decoded_and_encoded_sizes() {
        let mut clear = JSON.to_vec();
        clear.resize(96 * 1024, b' ');
        let archive = pack(&clear, &Limits::DEFAULT).unwrap();
        assert!(archive.bytes.len() < clear.len());
        let limits = Limits {
            max_bytes: clear.len() - 1,
            ..Limits::DEFAULT
        };
        assert!(import(&archive.bytes, limits).is_err());
        assert!(pack(&clear, &limits).is_err());
        let limits = Limits {
            max_bytes: archive.bytes.len() - 1,
            ..Limits::DEFAULT
        };
        assert!(matches!(
            import(&archive.bytes, limits),
            Err(ImportError::TooLarge(_))
        ));
    }
}
