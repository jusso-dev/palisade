//! Signed offline application capture envelopes (`palisade.signed-capture.v1`, #72).
//!
//! Wraps a `palisade.capture.v1` JSON payload with an Ed25519 signature under
//! [`Domain::Capture`] over `SHA-256(payload)` and the signer's public key
//! SPKI SHA-256 fingerprint so operators can transfer captures across air-gaps
//! and verify integrity and key pinning on import.

#![forbid(unsafe_code)]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

use crate::events::Sha256Hex;
use crate::pki::crypto::{self, PrivateKey, Rng};
use crate::pki::{Domain, KeyType, PublicKey, SignatureAlgorithm};

/// Schema tag for signed application capture envelopes.
pub const SIGNED_CAPTURE_SCHEMA: &str = "palisade.signed-capture.v1";

/// Signed envelope carrying an opaque `palisade.capture.v1` JSON payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCapture {
    /// Must equal [`SIGNED_CAPTURE_SCHEMA`].
    pub schema: String,
    /// Exact UTF-8 JSON bytes of the `palisade.capture.v1` capture document.
    pub payload: String,
    /// Standard base64 encoding of the 32-byte raw Ed25519 public key.
    pub public_key: String,
    /// Standard base64 encoding of the 64-byte Ed25519 signature over
    /// `Domain::Capture || SHA-256(payload)`.
    pub signature: String,
    /// SHA-256 of the signer's SubjectPublicKeyInfo DER encoding.
    pub key_sha256: Sha256Hex,
}

impl SignedCapture {
    /// Signs `payload` with a freshly generated in-memory Ed25519 key.
    ///
    /// # Errors
    ///
    /// Returns an error if key generation or signing fails.
    pub fn sign_ephemeral(payload: String) -> Result<Self, String> {
        let rng = Rng::new();
        let secret = PrivateKey::generate(SignatureAlgorithm::Ed25519, &rng)
            .map_err(|e| format!("cannot generate capture signing key: {}", e.0))?;
        let public = PublicKey::from_raw(KeyType::Ed25519, secret.raw_public_key())
            .map_err(|e| format!("cannot encode capture public key: {e}"))?;
        let digest = crypto::sha256(payload.as_bytes());
        let signature = secret
            .sign(&rng, &Domain::Capture.message(&digest))
            .map_err(|e| format!("cannot sign capture payload: {}", e.0))?;
        Ok(Self {
            schema: SIGNED_CAPTURE_SCHEMA.to_owned(),
            payload,
            public_key: STANDARD.encode(public.raw()),
            signature: STANDARD.encode(&signature),
            key_sha256: public.spki_sha256(),
        })
    }

    /// Verifies the envelope schema, key fingerprint, optional caller pin, and
    /// Ed25519 signature over `payload`.
    ///
    /// Returns the verified payload string and signer SPKI SHA-256 fingerprint.
    ///
    /// # Errors
    ///
    /// Fails closed on any schema, encoding, key-pin, or cryptographic mismatch.
    pub fn verify(&self, key_pin: Option<Sha256Hex>) -> Result<(&str, Sha256Hex), String> {
        if self.schema != SIGNED_CAPTURE_SCHEMA {
            return Err(format!(
                "signed capture schema {:?} is not {SIGNED_CAPTURE_SCHEMA}",
                self.schema
            ));
        }
        let raw_key = STANDARD
            .decode(self.public_key.as_bytes())
            .map_err(|e| format!("invalid capture public key encoding: {e}"))?;
        let raw_sig = STANDARD
            .decode(self.signature.as_bytes())
            .map_err(|e| format!("invalid capture signature encoding: {e}"))?;
        let public = PublicKey::from_raw(KeyType::Ed25519, &raw_key)
            .map_err(|e| format!("invalid capture public key: {e}"))?;
        let actual_pin = public.spki_sha256();
        if actual_pin != self.key_sha256 {
            return Err("capture key_sha256 does not match the embedded public key".into());
        }
        if key_pin.is_some_and(|pin| pin != actual_pin) {
            return Err("capture signing key differs from the supplied pin".into());
        }
        let digest = crypto::sha256(self.payload.as_bytes());
        if !public.verify(
            SignatureAlgorithm::Ed25519,
            Domain::Capture,
            &digest,
            &raw_sig,
        ) {
            return Err("invalid capture signature".into());
        }
        Ok((self.payload.as_str(), actual_pin))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{"schema":"palisade.capture.v1","kind":"folder","name":"Example","captured_at":"2026-12-01T00:00:00Z","files":[]}"#;

    #[test]
    fn signed_capture_round_trips_and_enforces_pin_and_integrity() {
        let env = SignedCapture::sign_ephemeral(SAMPLE.to_owned()).unwrap();
        let (payload, pin) = env.verify(None).unwrap();
        assert_eq!(payload, SAMPLE);
        assert_eq!(pin, env.key_sha256);
        assert!(env.verify(Some(pin)).is_ok());

        let other = SignedCapture::sign_ephemeral(SAMPLE.to_owned()).unwrap();
        assert_ne!(other.key_sha256, pin);
        assert!(env.verify(Some(other.key_sha256)).is_err());

        let mut tampered = env.clone();
        tampered.payload.push(' ');
        assert!(tampered.verify(None).is_err());

        let mut wrong_pin = env;
        wrong_pin.key_sha256 = other.key_sha256;
        assert!(wrong_pin.verify(None).is_err());
    }
}
