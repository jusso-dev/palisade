//! OAuth2 client-credentials access tokens (Ed25519-signed JWTs) with a
//! rotating `kid`, a published JWKS, and strict header checks that reject
//! `alg` confusion (#187).
//!
//! Only `alg: EdDSA` with `typ: at+jwt` and a known `kid` is accepted. A
//! token claiming `none`, an HMAC algorithm or an RSA/ECDSA algorithm is
//! refused before any signature work, so a public key can never be used as
//! an HMAC secret.

#![forbid(unsafe_code)]

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SystemRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use zeroize::Zeroizing;

use crate::mgmt::auth::random_bytes;
use crate::mgmt::tracked::{Part, Tracked, TrackedGuard, lock_tracked, part_value, secret_bytes};

/// The only accepted JWT `alg`.
pub const JWT_ALG: &str = "EdDSA";
/// The JWT `typ` of access tokens (RFC 9068).
pub const JWT_TYP: &str = "at+jwt";
/// Default `iss` claim.
pub const DEFAULT_ISSUER: &str = "palisade";
/// The `aud` claim of access tokens.
pub const AUDIENCE: &str = "palisade-api";
/// Default access token lifetime (1 hour).
pub const DEFAULT_ACCESS_TOKEN_TTL_SECS: i64 = 3_600;
/// Shortest configurable access token lifetime (5 minutes).
pub const MIN_ACCESS_TOKEN_TTL_SECS: i64 = 300;
/// Longest configurable access token lifetime (12 hours).
pub const MAX_ACCESS_TOKEN_TTL_SECS: i64 = 43_200;
/// Allowed clock skew for `nbf`.
const CLOCK_SKEW_SECS: i64 = 30;

/// Proof-of-possession confirmation (RFC 8705 certificate binding).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confirmation {
    /// Base64url SHA-256 thumbprint of the client certificate.
    #[serde(rename = "x5t#S256")]
    pub x5t_s256: String,
}

/// Access token claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessClaims {
    /// Issuer.
    pub iss: String,
    /// API client ID.
    pub sub: String,
    /// Audience.
    pub aud: String,
    /// Tenant the token acts in.
    pub tenant: String,
    /// Space-separated granted permission IDs.
    pub scope: String,
    /// Unique token ID, checked against the revocation list.
    pub jti: String,
    /// Issued at (epoch seconds).
    pub iat: i64,
    /// Not before (epoch seconds).
    pub nbf: i64,
    /// Expiry (epoch seconds).
    pub exp: i64,
    /// Certificate binding, if the client is mTLS-bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnf: Option<Confirmation>,
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    typ: Option<String>,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    crit: Option<Value>,
}

/// Why an access token was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtError {
    /// Not three base64url segments of JSON, or a `crit` header.
    Malformed,
    /// `alg` other than `EdDSA`, or a wrong `typ`.
    UnsupportedAlg,
    /// No such signing key.
    UnknownKey,
    /// Signature does not verify.
    BadSignature,
    /// Past `exp`.
    Expired,
    /// Before `nbf`.
    NotYetValid,
    /// Wrong `iss` or `aud`.
    WrongIssuer,
}

impl fmt::Display for JwtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed access token",
            Self::UnsupportedAlg => "unsupported token algorithm or type",
            Self::UnknownKey => "unknown signing key",
            Self::BadSignature => "bad token signature",
            Self::Expired => "access token expired",
            Self::NotYetValid => "access token not yet valid",
            Self::WrongIssuer => "wrong token issuer or audience",
        })
    }
}

/// Whether `raw` looks like a compact JWS (rather than an opaque token).
#[must_use]
pub fn looks_like_jwt(raw: &str) -> bool {
    raw.starts_with("eyJ") && raw.bytes().filter(|&b| b == b'.').count() == 2
}

/// Base64url SHA-256 thumbprint of a DER certificate (RFC 8705 `x5t#S256`).
#[must_use]
pub fn cert_thumbprint(der: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(ring::digest::digest(&ring::digest::SHA256, der))
}

/// A fresh random `jti`.
///
/// # Errors
///
/// When the operating system CSPRNG fails.
pub fn new_jti() -> Result<String, &'static str> {
    Ok(URL_SAFE_NO_PAD.encode(random_bytes::<16>()?))
}

struct KeyEntry {
    kid: String,
    pair: Ed25519KeyPair,
    public: Vec<u8>,
    retired_at: Option<i64>,
    pkcs8: Zeroizing<Vec<u8>>,
}

/// A [`KeyEntry`] in the database. Its kind is encrypted.
#[derive(Serialize, Deserialize)]
struct StoredKeyEntry {
    #[serde(with = "secret_bytes")]
    pkcs8: Zeroizing<Vec<u8>>,
    retired_at: Option<i64>,
}

impl Serialize for KeyEntry {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        StoredKeyEntry {
            pkcs8: self.pkcs8.clone(),
            retired_at: self.retired_at,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for KeyEntry {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let stored = StoredKeyEntry::deserialize(deserializer)?;
        let mut key = load_key(stored.pkcs8).map_err(serde::de::Error::custom)?;
        key.retired_at = stored.retired_at;
        Ok(key)
    }
}

/// Ed25519 signing keys: one active key and retired keys kept for
/// verification until every token they signed has expired.
pub struct JwtSigner {
    keys: Tracked<Vec<KeyEntry>>,
    issuer: String,
}

impl fmt::Debug for JwtSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtSigner")
            .field("issuer", &self.issuer)
            .field("active_kid", &self.active_kid())
            .finish_non_exhaustive()
    }
}

fn new_key() -> Result<KeyEntry, &'static str> {
    let rng = SystemRandom::new();
    let pkcs8 =
        Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "Ed25519 key generation failed")?;
    load_key(Zeroizing::new(pkcs8.as_ref().to_vec()))
}

fn load_key(pkcs8: Zeroizing<Vec<u8>>) -> Result<KeyEntry, &'static str> {
    let pair = Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|_| "Ed25519 key load failed")?;
    let public = pair.public_key().as_ref().to_vec();
    let digest = ring::digest::digest(&ring::digest::SHA256, &public);
    let kid = URL_SAFE_NO_PAD.encode(digest.as_ref().get(..12).unwrap_or_default());
    Ok(KeyEntry {
        kid,
        pair,
        public,
        retired_at: None,
        pkcs8,
    })
}

impl JwtSigner {
    /// A signer for `issuer` with a fresh active key.
    ///
    /// # Errors
    ///
    /// When key generation fails.
    pub fn generate(issuer: &str) -> Result<Self, &'static str> {
        Ok(Self {
            keys: Tracked::new(vec![new_key()?]),
            issuer: issuer.to_owned(),
        })
    }

    /// The stored state (ADR 0023).
    pub(crate) fn part(&self) -> Part<'_> {
        part_value!(self.keys, "oauth_signing_key", self)
    }

    /// Makes the first key, unless there is an active one.
    ///
    /// # Errors
    ///
    /// When key generation fails.
    pub(crate) fn ensure_key(&self) -> Result<(), &'static str> {
        let mut keys = self.lock();
        if keys.iter().all(|k| k.retired_at.is_some()) {
            keys.insert(0, new_key()?);
        }
        Ok(())
    }

    fn lock(&self) -> TrackedGuard<'_, Vec<KeyEntry>> {
        lock_tracked(&self.keys)
    }

    /// The `iss` this signer issues and accepts.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The `kid` of the active key.
    #[must_use]
    pub fn active_kid(&self) -> String {
        self.lock()
            .iter()
            .find(|k| k.retired_at.is_none())
            .map(|k| k.kid.clone())
            .unwrap_or_default()
    }

    /// Retires the active key and starts signing with a new one. Retired
    /// keys verify until the longest token lifetime has passed, then are
    /// dropped. Returns the new `kid`.
    ///
    /// # Errors
    ///
    /// When key generation fails.
    pub fn rotate(&self, now: i64) -> Result<String, &'static str> {
        let fresh = new_key()?;
        let kid = fresh.kid.clone();
        let mut keys = self.lock();
        for k in keys.iter_mut() {
            k.retired_at.get_or_insert(now);
        }
        keys.retain(|k| {
            k.retired_at
                .is_none_or(|r| now - r <= MAX_ACCESS_TOKEN_TTL_SECS + CLOCK_SKEW_SECS)
        });
        keys.insert(0, fresh);
        Ok(kid)
    }

    /// Signs `claims` with the active key.
    ///
    /// # Errors
    ///
    /// When the claims cannot be serialised or no active key exists.
    pub fn sign(&self, claims: &AccessClaims) -> Result<String, &'static str> {
        let keys = self.lock();
        let key = keys
            .iter()
            .find(|k| k.retired_at.is_none())
            .ok_or("no active signing key")?;
        let header = json!({ "alg": JWT_ALG, "typ": JWT_TYP, "kid": key.kid });
        let header = serde_json::to_vec(&header).map_err(|_| "header encoding failed")?;
        let payload = serde_json::to_vec(claims).map_err(|_| "claims encoding failed")?;
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(payload)
        );
        let sig = key.pair.sign(input.as_bytes());
        Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref())))
    }

    /// Verifies `token` and returns its claims.
    ///
    /// # Errors
    ///
    /// [`JwtError`] for any structural, algorithm, key, signature, issuer or
    /// time failure.
    pub fn verify(&self, token: &str, now: i64) -> Result<AccessClaims, JwtError> {
        let mut parts = token.split('.');
        let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(JwtError::Malformed);
        };
        let header_bytes = URL_SAFE_NO_PAD.decode(h).map_err(|_| JwtError::Malformed)?;
        let header: JwtHeader =
            serde_json::from_slice(&header_bytes).map_err(|_| JwtError::Malformed)?;
        // Algorithm pinning first: nothing else in the header is trusted.
        if header.alg != JWT_ALG {
            return Err(JwtError::UnsupportedAlg);
        }
        if header.typ.as_deref() != Some(JWT_TYP) {
            return Err(JwtError::UnsupportedAlg);
        }
        if header.crit.is_some() {
            return Err(JwtError::Malformed);
        }
        let kid = header.kid.ok_or(JwtError::UnknownKey)?;
        let sig = URL_SAFE_NO_PAD.decode(s).map_err(|_| JwtError::Malformed)?;
        let public = {
            let keys = self.lock();
            keys.iter()
                .find(|k| k.kid == kid)
                .map(|k| k.public.clone())
                .ok_or(JwtError::UnknownKey)?
        };
        let input_len = h.len() + 1 + p.len();
        let input = token.get(..input_len).ok_or(JwtError::Malformed)?;
        UnparsedPublicKey::new(&ED25519, &public)
            .verify(input.as_bytes(), &sig)
            .map_err(|_| JwtError::BadSignature)?;
        let payload = URL_SAFE_NO_PAD.decode(p).map_err(|_| JwtError::Malformed)?;
        let claims: AccessClaims =
            serde_json::from_slice(&payload).map_err(|_| JwtError::Malformed)?;
        if claims.iss != self.issuer || claims.aud != AUDIENCE {
            return Err(JwtError::WrongIssuer);
        }
        if claims.exp <= now {
            return Err(JwtError::Expired);
        }
        if claims.nbf > now + CLOCK_SKEW_SECS {
            return Err(JwtError::NotYetValid);
        }
        Ok(claims)
    }

    /// The JSON Web Key Set (RFC 7517 / RFC 8037) of every key that may
    /// still verify a token.
    #[must_use]
    pub fn jwks(&self) -> Value {
        let keys: Vec<Value> = self
            .lock()
            .iter()
            .map(|k| {
                json!({
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "alg": JWT_ALG,
                    "use": "sig",
                    "kid": k.kid,
                    "x": URL_SAFE_NO_PAD.encode(&k.public),
                })
            })
            .collect();
        json!({ "keys": keys })
    }
}
