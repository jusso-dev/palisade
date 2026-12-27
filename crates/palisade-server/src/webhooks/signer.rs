//! Payload signing and receiver-side verification (#188).
//!
//! Every delivery carries
//!
//! ```text
//! Palisade-Webhook-Id: <event id>
//! Palisade-Webhook-Timestamp: <unix seconds>
//! X-Palisade-Signature: t=<unix seconds>,v1=<hex>[,v1=<hex>]
//! ```
//!
//! where each `v1` is `hex(HMAC-SHA256(secret, "{id}.{timestamp}.{body}"))`
//! (`ring::hmac`). While a secret is being rotated, the previous secret
//! stays valid for an overlap window and the header carries one `v1` per
//! active secret, newest first, so receivers can switch at their own pace.
//!
//! [`verify`] is the reference receiver check: it parses the header,
//! refuses timestamps outside the replay window (default
//! [`DEFAULT_TOLERANCE_SECS`], five minutes) and compares every candidate in
//! constant time. Receivers should also deduplicate on the event id.

#![forbid(unsafe_code)]

use base64::Engine as _;

use crate::mgmt::tracked::Sealed;
use crate::secret::Secret;

/// The signature header.
pub const SIGNATURE_HEADER: &str = "X-Palisade-Signature";
/// The event id header, for receiver deduplication.
pub const ID_HEADER: &str = "Palisade-Webhook-Id";
/// The signing timestamp header.
pub const TIMESTAMP_HEADER: &str = "Palisade-Webhook-Timestamp";
/// The default replay window for [`verify`], in seconds.
pub const DEFAULT_TOLERANCE_SECS: i64 = 5 * 60;
/// How long the previous secret stays valid after a rotation, by default.
pub const DEFAULT_ROTATION_OVERLAP_SECS: i64 = 24 * 60 * 60;
/// The prefix of generated signing secrets.
pub const SECRET_PREFIX: &str = "pwhsec_";

/// `hex(HMAC-SHA256(secret, "{id}.{timestamp}.{body}"))`.
#[must_use]
pub fn sign(secret: &[u8], id: &str, timestamp: i64, body: &[u8]) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let mut ctx = ring::hmac::Context::with_key(&key);
    ctx.update(id.as_bytes());
    ctx.update(b".");
    ctx.update(timestamp.to_string().as_bytes());
    ctx.update(b".");
    ctx.update(body);
    crate::notify::approval::hex(ctx.sign().as_ref())
}

/// The `X-Palisade-Signature` value for `secrets` (newest first).
#[must_use]
pub fn signature_header(secrets: &[&[u8]], id: &str, timestamp: i64, body: &[u8]) -> String {
    let mut out = format!("t={timestamp}");
    for secret in secrets {
        out.push_str(",v1=");
        out.push_str(&sign(secret, id, timestamp, body));
    }
    out
}

/// Why [`verify`] refused a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// The header is missing parts or malformed.
    Malformed,
    /// The timestamp is outside the replay window.
    Expired,
    /// No signature matched any secret.
    Mismatch,
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed signature header",
            Self::Expired => "signature timestamp outside the replay window",
            Self::Mismatch => "signature mismatch",
        })
    }
}

impl std::error::Error for VerifyError {}

/// Verifies a received `X-Palisade-Signature` `header` for event `id` and
/// `body` against any of `secrets`, at `now_secs`, allowing
/// `tolerance_secs` of clock skew either way.
///
/// # Errors
///
/// [`VerifyError`] when the header is malformed, too old or too new, or no
/// `v1` signature matches.
pub fn verify(
    header: &str,
    id: &str,
    body: &[u8],
    secrets: &[&[u8]],
    now_secs: i64,
    tolerance_secs: i64,
) -> Result<(), VerifyError> {
    let mut timestamp = None;
    let mut candidates = Vec::new();
    for part in header.split(',') {
        let (k, v) = part.trim().split_once('=').ok_or(VerifyError::Malformed)?;
        match k {
            "t" => {
                if timestamp.is_some() {
                    return Err(VerifyError::Malformed);
                }
                timestamp = Some(v.parse::<i64>().map_err(|_| VerifyError::Malformed)?);
            }
            "v1" => candidates.push(v),
            _ => {}
        }
    }
    let ts = timestamp.ok_or(VerifyError::Malformed)?;
    if candidates.is_empty() {
        return Err(VerifyError::Malformed);
    }
    let Ok(max_skew) = u64::try_from(tolerance_secs) else {
        return Err(VerifyError::Expired);
    };
    if now_secs.abs_diff(ts) > max_skew {
        return Err(VerifyError::Expired);
    }
    for secret in secrets {
        let want = sign(secret, id, ts, body);
        if candidates
            .iter()
            .any(|c| palisade_proto::secrets::constant_time_eq(c.as_bytes(), want.as_bytes()))
        {
            return Ok(());
        }
    }
    Err(VerifyError::Mismatch)
}

/// Generates a new signing secret: [`SECRET_PREFIX`] and 256 random bits,
/// base64url without padding.
///
/// # Errors
///
/// When the system CSPRNG fails.
pub fn generate_secret() -> Result<Secret<String>, &'static str> {
    let bytes = crate::mgmt::auth::random_bytes::<32>()?;
    Ok(Secret::new(format!(
        "{SECRET_PREFIX}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    )))
}

/// A webhook's signing secrets: the current one and, during a rotation,
/// the previous one until its overlap ends.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct SigningKeys {
    current: Sealed<String>,
    previous: Option<(Sealed<String>, i64)>,
}

impl std::fmt::Debug for SigningKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKeys")
            .field("previous_expires_at", &self.previous.as_ref().map(|p| p.1))
            .finish_non_exhaustive()
    }
}

impl SigningKeys {
    /// Keys with `current` only.
    #[must_use]
    pub const fn new(current: Secret<String>) -> Self {
        Self {
            current: Sealed(current),
            previous: None,
        }
    }

    /// Makes `next` current and keeps the old secret valid until
    /// `now_secs + overlap_secs`. A zero overlap drops it at once.
    pub fn rotate(&mut self, next: Secret<String>, now_secs: i64, overlap_secs: i64) {
        let old = std::mem::replace(&mut self.current, Sealed(next));
        self.previous = (overlap_secs > 0).then(|| (old, now_secs.saturating_add(overlap_secs)));
    }

    /// When the previous secret stops being used, if a rotation is open.
    #[must_use]
    pub fn previous_expires_at(&self, now_secs: i64) -> Option<i64> {
        self.previous
            .as_ref()
            .map(|p| p.1)
            .filter(|exp| *exp > now_secs)
    }

    /// The `X-Palisade-Signature` value at `now_secs`, signed with every
    /// active secret, newest first.
    #[must_use]
    pub fn header(&self, id: &str, now_secs: i64, body: &[u8]) -> String {
        let mut secrets: Vec<&[u8]> = vec![self.current.expose().as_bytes()];
        if let Some((prev, exp)) = &self.previous
            && *exp > now_secs
        {
            secrets.push(prev.expose().as_bytes());
        }
        signature_header(&secrets, id, now_secs, body)
    }
}
