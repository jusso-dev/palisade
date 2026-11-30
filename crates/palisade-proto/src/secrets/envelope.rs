//! Row-level envelope encryption for sensitive server columns (#227).
//!
//! Each encrypted value uses a freshly generated 256-bit data encryption key
//! (DEK) with AES-256-GCM (ADR 0017). The DEK seals exactly one row value and
//! is wrapped by a key encryption key (KEK) behind [`KekProvider`]:
//!
//! - **Value AAD**: `"palisade-row-val-v1\0"` plus the tenant ID and
//!   length-prefixed `table`, `column` and `row_id`. A ciphertext cannot be
//!   moved across tenants, tables, columns or rows.
//! - **Wrap AAD**: `"palisade-row-dek-v1\0"` plus the same row context and
//!   `kek_id`, so a wrapped DEK cannot be transplanted either.
//! - **Rotation by re-wrap**: [`EncryptedField::rewrap`] unwraps the DEK
//!   under its current KEK and wraps it under the provider's active KEK
//!   without re-encrypting the row payload.
//! - **ADR 0017 nonce bound**: every DEK seals once, and
//!   [`SoftwareKekProvider`] enforces the 2^32 seal limit per KEK.
//!
//! # Binary format (`PLEF`)
//!
//! All integers are big-endian.
//!
//! ```text
//! "PLEF" version:u8 (= 1)
//! kek_id_len:u8 kek_id:[u8; kek_id_len]
//! wrapped_dek_len:u16 wrapped_dek:[u8; wrapped_dek_len]
//! ciphertext:[u8; ..]   (nonce:12 || payload || tag:16)
//! ```

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use zeroize::Zeroizing;

use crate::events::TenantId;
use crate::pki::crypto::{self, AeadKey, NONCE_LEN, TAG_LEN};

/// Binary magic for an encoded [`EncryptedField`].
pub const MAGIC: [u8; 4] = *b"PLEF";
/// Current [`EncryptedField`] binary format version.
pub const FORMAT_VERSION: u8 = 1;
/// Maximum byte length of a [`KekId`].
pub const MAX_KEK_ID_LEN: usize = 64;
/// Maximum byte length of `table`, `column` or `row_id` in [`RowContext`].
pub const MAX_CONTEXT_PART_LEN: usize = 128;
/// Maximum byte length of a wrapped DEK blob.
pub const MAX_WRAPPED_DEK_LEN: usize = 1024;
/// Maximum byte length of an encoded [`EncryptedField`] (1 MiB).
pub const MAX_FIELD_LEN: usize = 1024 * 1024;

const VALUE_DOMAIN: &[u8] = b"palisade-row-val-v1\0";
const WRAP_DOMAIN: &[u8] = b"palisade-row-dek-v1\0";
const DEK_LEN: usize = 32;

/// Why envelope encryption, decryption, re-wrapping or decoding failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnvelopeError {
    /// A KEK identifier is empty, too long or contains disallowed characters.
    InvalidKekId,
    /// A row context part (`table`, `column` or `row_id`) is empty or too long.
    InvalidContext(&'static str),
    /// The named KEK is not present in the provider.
    UnknownKek(String),
    /// The KEK has reached its ADR 0017 seal limit and must be rotated.
    SealLimitReached(String),
    /// The encoded field is malformed.
    Malformed(&'static str),
    /// Authentication failed (wrong key, wrong row context or tampered bytes).
    Authentication,
    /// The KEK provider returned a backend error.
    Backend(String),
    /// The OS secure random source or cipher failed.
    Crypto(&'static str),
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKekId => f.write_str("KEK ID must be 1..=64 ASCII [A-Za-z0-9._-] bytes"),
            Self::InvalidContext(what) => write!(f, "invalid envelope row context: {what}"),
            Self::UnknownKek(id) => write!(f, "unknown KEK `{id}`"),
            Self::SealLimitReached(id) => {
                write!(f, "KEK `{id}` reached its ADR 0017 seal limit; rotate it")
            }
            Self::Malformed(reason) => write!(f, "malformed encrypted field: {reason}"),
            Self::Authentication => {
                f.write_str("encrypted field did not authenticate for this row context")
            }
            Self::Backend(msg) => write!(f, "KEK backend error: {msg}"),
            Self::Crypto(msg) => write!(f, "cryptographic failure: {msg}"),
        }
    }
}

impl std::error::Error for EnvelopeError {}

/// Identifier for a key encryption key (KEK) version.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KekId(String);

impl KekId {
    /// Validates and wraps a KEK identifier (`1..=64` ASCII `[A-Za-z0-9._-]`).
    ///
    /// # Errors
    ///
    /// [`EnvelopeError::InvalidKekId`] on invalid characters or length.
    pub fn new(id: impl Into<String>) -> Result<Self, EnvelopeError> {
        let id = id.into();
        if id.is_empty()
            || id.len() > MAX_KEK_ID_LEN
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(EnvelopeError::InvalidKekId);
        }
        Ok(Self(id))
    }

    /// The string form of the KEK ID.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KekId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The row coordinates authenticated as AAD for both the wrapped DEK and the
/// row ciphertext.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RowContext<'a> {
    /// Owning tenant.
    pub tenant_id: TenantId,
    /// Database table name (for example `"webhook_endpoint"`).
    pub table: &'a str,
    /// Column name (for example `"signing_secret"`).
    pub column: &'a str,
    /// Stable row primary key (for example a UUID string).
    pub row_id: &'a str,
}

impl RowContext<'_> {
    fn validate(&self) -> Result<(), EnvelopeError> {
        for (name, part) in [
            ("table", self.table),
            ("column", self.column),
            ("row_id", self.row_id),
        ] {
            if part.is_empty() || part.len() > MAX_CONTEXT_PART_LEN {
                return Err(EnvelopeError::InvalidContext(name));
            }
        }
        Ok(())
    }

    fn value_aad(&self) -> Result<Vec<u8>, EnvelopeError> {
        self.validate()?;
        let mut out = Vec::with_capacity(
            VALUE_DOMAIN.len() + 16 + 12 + self.table.len() + self.column.len() + self.row_id.len(),
        );
        out.extend_from_slice(VALUE_DOMAIN);
        out.extend_from_slice(self.tenant_id.0.as_bytes());
        push_len_prefixed(&mut out, self.table.as_bytes());
        push_len_prefixed(&mut out, self.column.as_bytes());
        push_len_prefixed(&mut out, self.row_id.as_bytes());
        Ok(out)
    }

    fn wrap_aad(&self, kek_id: &KekId) -> Result<Vec<u8>, EnvelopeError> {
        self.validate()?;
        let mut out = Vec::with_capacity(
            WRAP_DOMAIN.len()
                + 16
                + 16
                + self.table.len()
                + self.column.len()
                + self.row_id.len()
                + kek_id.as_str().len(),
        );
        out.extend_from_slice(WRAP_DOMAIN);
        out.extend_from_slice(self.tenant_id.0.as_bytes());
        push_len_prefixed(&mut out, self.table.as_bytes());
        push_len_prefixed(&mut out, self.column.as_bytes());
        push_len_prefixed(&mut out, self.row_id.as_bytes());
        push_len_prefixed(&mut out, kek_id.as_str().as_bytes());
        Ok(out)
    }
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Key-encryption-key backend for wrapping and unwrapping per-row DEKs.
///
/// Implementations may be an in-process software keyring
/// ([`SoftwareKekProvider`]), an HSM or a cloud KMS.
pub trait KekProvider: Send + Sync {
    /// The KEK ID used for newly encrypted or re-wrapped rows.
    fn active_kek_id(&self) -> KekId;

    /// Wraps a 32-byte DEK under `kek_id` authenticating `aad`.
    ///
    /// # Errors
    ///
    /// [`EnvelopeError`] if the KEK is missing, exhausted or the backend fails.
    fn wrap_dek(
        &self,
        kek_id: &KekId,
        aad: &[u8],
        dek: &[u8; DEK_LEN],
    ) -> Result<Vec<u8>, EnvelopeError>;

    /// Unwraps a previously wrapped DEK under `kek_id` verifying `aad`.
    ///
    /// # Errors
    ///
    /// [`EnvelopeError`] if the KEK is missing, authentication fails or the
    /// unwrapped length is not 32 bytes.
    fn unwrap_dek(
        &self,
        kek_id: &KekId,
        aad: &[u8],
        wrapped: &[u8],
    ) -> Result<Zeroizing<[u8; DEK_LEN]>, EnvelopeError>;
}

struct KekSlot {
    key: AeadKey,
    fingerprint: [u8; 32],
    seals: AtomicU64,
    limit: u64,
}

/// An in-memory AES-256-GCM [`KekProvider`] supporting multi-version KEKs,
/// rotation and ADR 0017 seal counting within one process lifetime.
///
/// For production deployments where a KEK survives restarts, wrap a durable
/// HSM, KMS or persisted seal-count store behind [`KekProvider`]. `Debug`
/// never prints key bytes.
pub struct SoftwareKekProvider {
    active: KekId,
    keys: BTreeMap<KekId, KekSlot>,
}

impl SoftwareKekProvider {
    /// Maximum seals per KEK before rotation is required (ADR 0017).
    pub const SEAL_LIMIT: u64 = 1 << 32;

    /// Creates a provider with one active KEK from raw 32-byte key material.
    ///
    /// # Errors
    ///
    /// [`EnvelopeError::Crypto`] if the key cannot be initialised.
    pub fn new(kek_id: KekId, raw_key: &[u8; 32]) -> Result<Self, EnvelopeError> {
        let mut keys = BTreeMap::new();
        keys.insert(
            kek_id.clone(),
            KekSlot {
                key: AeadKey::new(raw_key).map_err(|e| EnvelopeError::Crypto(e.0))?,
                fingerprint: crypto::sha256(raw_key),
                seals: AtomicU64::new(0),
                limit: Self::SEAL_LIMIT,
            },
        );
        Ok(Self {
            active: kek_id,
            keys,
        })
    }

    /// Generates a fresh random active KEK with `kek_id`.
    ///
    /// # Errors
    ///
    /// [`EnvelopeError::Crypto`] if the CSPRNG fails.
    pub fn generate(kek_id: KekId) -> Result<Self, EnvelopeError> {
        let mut raw = Zeroizing::new([0u8; 32]);
        crypto::random(&mut *raw).map_err(|e| EnvelopeError::Crypto(e.0))?;
        Self::new(kek_id, &raw)
    }

    /// Adds a new KEK and makes it active while retaining older KEKs so
    /// existing rows can still be opened and re-wrapped.
    ///
    /// Refuses reusing key material already present under another `KekId`,
    /// so rotating cannot reset a key's ADR 0017 seal count.
    ///
    /// # Errors
    ///
    /// [`EnvelopeError::Backend`] if `kek_id` already exists or `raw_key`
    /// duplicates an existing KEK.
    pub fn rotate(&mut self, kek_id: KekId, raw_key: &[u8; 32]) -> Result<(), EnvelopeError> {
        if self.keys.contains_key(&kek_id) {
            return Err(EnvelopeError::Backend(format!(
                "KEK `{kek_id}` already exists"
            )));
        }
        let fingerprint = crypto::sha256(raw_key);
        if self
            .keys
            .values()
            .any(|slot| crypto::constant_time_eq(&slot.fingerprint, &fingerprint))
        {
            return Err(EnvelopeError::Backend(
                "rotation must use fresh KEK key material".to_owned(),
            ));
        }
        self.keys.insert(
            kek_id.clone(),
            KekSlot {
                key: AeadKey::new(raw_key).map_err(|e| EnvelopeError::Crypto(e.0))?,
                fingerprint,
                seals: AtomicU64::new(0),
                limit: Self::SEAL_LIMIT,
            },
        );
        self.active = kek_id;
        Ok(())
    }

    /// Removes a non-active KEK after all rows have been re-wrapped.
    ///
    /// # Errors
    ///
    /// [`EnvelopeError::Backend`] if attempting to retire the active KEK.
    pub fn retire(&mut self, kek_id: &KekId) -> Result<bool, EnvelopeError> {
        if &self.active == kek_id {
            return Err(EnvelopeError::Backend(
                "cannot retire the active KEK".to_owned(),
            ));
        }
        Ok(self.keys.remove(kek_id).is_some())
    }

    /// Sets a lower seal limit on the active KEK (for testing rotation).
    #[cfg(test)]
    pub fn set_limit_for_test(&mut self, kek_id: &KekId, limit: u64) {
        if let Some(slot) = self.keys.get_mut(kek_id) {
            slot.limit = limit.min(Self::SEAL_LIMIT);
        }
    }
}

impl fmt::Debug for SoftwareKekProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let summary: BTreeMap<&str, u64> = self
            .keys
            .iter()
            .map(|(id, slot)| (id.as_str(), slot.seals.load(Ordering::Relaxed)))
            .collect();
        f.debug_struct("SoftwareKekProvider")
            .field("active", &self.active)
            .field("keys", &summary)
            .finish()
    }
}

impl KekProvider for SoftwareKekProvider {
    fn active_kek_id(&self) -> KekId {
        self.active.clone()
    }

    fn wrap_dek(
        &self,
        kek_id: &KekId,
        aad: &[u8],
        dek: &[u8; DEK_LEN],
    ) -> Result<Vec<u8>, EnvelopeError> {
        let slot = self
            .keys
            .get(kek_id)
            .ok_or_else(|| EnvelopeError::UnknownKek(kek_id.to_string()))?;
        let mut current = slot.seals.load(Ordering::Relaxed);
        loop {
            if current >= slot.limit {
                return Err(EnvelopeError::SealLimitReached(kek_id.to_string()));
            }
            match slot.seals.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        slot.key
            .seal(aad, dek)
            .map_err(|e| EnvelopeError::Crypto(e.0))
    }

    fn unwrap_dek(
        &self,
        kek_id: &KekId,
        aad: &[u8],
        wrapped: &[u8],
    ) -> Result<Zeroizing<[u8; DEK_LEN]>, EnvelopeError> {
        let slot = self
            .keys
            .get(kek_id)
            .ok_or_else(|| EnvelopeError::UnknownKek(kek_id.to_string()))?;
        let opened = Zeroizing::new(
            slot.key
                .open(aad, wrapped)
                .ok_or(EnvelopeError::Authentication)?,
        );
        let arr: [u8; DEK_LEN] = opened
            .as_slice()
            .try_into()
            .map_err(|_| EnvelopeError::Authentication)?;
        Ok(Zeroizing::new(arr))
    }
}

/// An envelope-encrypted column value ready for database storage.
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptedField {
    kek_id: KekId,
    wrapped_dek: Vec<u8>,
    ciphertext: Vec<u8>,
}

impl EncryptedField {
    /// Generates a fresh per-row DEK, seals `plaintext` under `ctx` and wraps
    /// the DEK with `provider`'s active KEK.
    ///
    /// # Errors
    ///
    /// [`EnvelopeError`] if the row context is invalid, the KEK is exhausted
    /// or sealing fails.
    pub fn seal(
        ctx: &RowContext<'_>,
        plaintext: &[u8],
        provider: &dyn KekProvider,
    ) -> Result<Self, EnvelopeError> {
        let val_aad = ctx.value_aad()?;
        let kek_id = provider.active_kek_id();
        let wrap_aad = ctx.wrap_aad(&kek_id)?;

        // Pre-check minimum encoded PLEF size (at least 1 byte of wrapped DEK)
        // before encrypting or consuming a KEK seal.
        let min_encoded = 4usize
            .saturating_add(1)
            .saturating_add(1)
            .saturating_add(kek_id.as_str().len())
            .saturating_add(2)
            .saturating_add(1)
            .saturating_add(NONCE_LEN)
            .saturating_add(plaintext.len())
            .saturating_add(TAG_LEN);
        if min_encoded > MAX_FIELD_LEN {
            return Err(EnvelopeError::Malformed("encrypted field exceeds limit"));
        }

        let mut dek = Zeroizing::new([0u8; DEK_LEN]);
        crypto::random(&mut *dek).map_err(|e| EnvelopeError::Crypto(e.0))?;
        let aead = AeadKey::new(&dek).map_err(|e| EnvelopeError::Crypto(e.0))?;
        let ciphertext = aead
            .seal(&val_aad, plaintext)
            .map_err(|e| EnvelopeError::Crypto(e.0))?;
        let wrapped_dek = provider.wrap_dek(&kek_id, &wrap_aad, &dek)?;
        if wrapped_dek.is_empty() || wrapped_dek.len() > MAX_WRAPPED_DEK_LEN {
            return Err(EnvelopeError::Malformed("invalid wrapped DEK length"));
        }

        let field = Self {
            kek_id,
            wrapped_dek,
            ciphertext,
        };
        if field.encoded_len() > MAX_FIELD_LEN {
            return Err(EnvelopeError::Malformed("encrypted field exceeds limit"));
        }
        Ok(field)
    }

    /// Unwraps the DEK and decrypts the row value, verifying `ctx` against
    /// both the wrapped DEK and the ciphertext.
    ///
    /// # Errors
    ///
    /// [`EnvelopeError`] if the KEK is unknown or authentication fails.
    pub fn open(
        &self,
        ctx: &RowContext<'_>,
        provider: &dyn KekProvider,
    ) -> Result<Zeroizing<Vec<u8>>, EnvelopeError> {
        let val_aad = ctx.value_aad()?;
        let wrap_aad = ctx.wrap_aad(&self.kek_id)?;
        let dek = provider.unwrap_dek(&self.kek_id, &wrap_aad, &self.wrapped_dek)?;
        let aead = AeadKey::new(&dek).map_err(|e| EnvelopeError::Crypto(e.0))?;
        let plaintext = aead
            .open(&val_aad, &self.ciphertext)
            .ok_or(EnvelopeError::Authentication)?;
        Ok(Zeroizing::new(plaintext))
    }

    /// Re-wraps the DEK under `provider`'s active KEK without re-encrypting
    /// the row ciphertext. Returns a clone unchanged if already wrapped under
    /// the active KEK.
    ///
    /// # Errors
    ///
    /// [`EnvelopeError`] if unwrapping under the old KEK or wrapping under
    /// the new KEK fails.
    pub fn rewrap(
        &self,
        ctx: &RowContext<'_>,
        provider: &dyn KekProvider,
    ) -> Result<Self, EnvelopeError> {
        let next_kek = provider.active_kek_id();
        if self.kek_id == next_kek {
            return Ok(self.clone());
        }
        let old_wrap_aad = ctx.wrap_aad(&self.kek_id)?;
        let new_wrap_aad = ctx.wrap_aad(&next_kek)?;
        let dek = provider.unwrap_dek(&self.kek_id, &old_wrap_aad, &self.wrapped_dek)?;
        let wrapped_dek = provider.wrap_dek(&next_kek, &new_wrap_aad, &dek)?;
        if wrapped_dek.is_empty() || wrapped_dek.len() > MAX_WRAPPED_DEK_LEN {
            return Err(EnvelopeError::Malformed("invalid wrapped DEK length"));
        }
        let field = Self {
            kek_id: next_kek,
            wrapped_dek,
            ciphertext: self.ciphertext.clone(),
        };
        if field.encoded_len() > MAX_FIELD_LEN {
            return Err(EnvelopeError::Malformed("encrypted field exceeds limit"));
        }
        Ok(field)
    }

    /// The KEK ID that wraps this field's DEK.
    #[must_use]
    pub const fn kek_id(&self) -> &KekId {
        &self.kek_id
    }

    fn encoded_len(&self) -> usize {
        4 + 1 + 1 + self.kek_id.as_str().len() + 2 + self.wrapped_dek.len() + self.ciphertext.len()
    }

    /// Encodes the field into its `PLEF` v1 binary form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        out.extend_from_slice(&MAGIC);
        out.push(FORMAT_VERSION);
        let kek_bytes = self.kek_id.as_str().as_bytes();
        out.push(u8::try_from(kek_bytes.len()).unwrap_or(0));
        out.extend_from_slice(kek_bytes);
        let dek_len = u16::try_from(self.wrapped_dek.len()).unwrap_or(0);
        out.extend_from_slice(&dek_len.to_be_bytes());
        out.extend_from_slice(&self.wrapped_dek);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Decodes a `PLEF` v1 binary blob.
    ///
    /// # Errors
    ///
    /// [`EnvelopeError::Malformed`] or [`EnvelopeError::InvalidKekId`].
    pub fn decode(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        if bytes.len() > MAX_FIELD_LEN {
            return Err(EnvelopeError::Malformed("exceeds maximum size"));
        }
        let magic = bytes
            .get(..4)
            .ok_or(EnvelopeError::Malformed("too short"))?;
        if magic != MAGIC {
            return Err(EnvelopeError::Malformed("wrong magic"));
        }
        let version = *bytes
            .get(4)
            .ok_or(EnvelopeError::Malformed("missing version"))?;
        if version != FORMAT_VERSION {
            return Err(EnvelopeError::Malformed("unsupported version"));
        }
        let kek_len = usize::from(
            *bytes
                .get(5)
                .ok_or(EnvelopeError::Malformed("missing kek_id length"))?,
        );
        let kek_end = 6usize
            .checked_add(kek_len)
            .ok_or(EnvelopeError::Malformed("kek_id overflow"))?;
        let kek_bytes = bytes
            .get(6..kek_end)
            .ok_or(EnvelopeError::Malformed("truncated kek_id"))?;
        let kek_str = std::str::from_utf8(kek_bytes).map_err(|_| EnvelopeError::InvalidKekId)?;
        let kek_id = KekId::new(kek_str)?;

        let dek_len_bytes: [u8; 2] = bytes
            .get(kek_end..kek_end + 2)
            .and_then(|s| s.try_into().ok())
            .ok_or(EnvelopeError::Malformed("truncated wrapped DEK length"))?;
        let dek_len = usize::from(u16::from_be_bytes(dek_len_bytes));
        if dek_len == 0 || dek_len > MAX_WRAPPED_DEK_LEN {
            return Err(EnvelopeError::Malformed("invalid wrapped DEK length"));
        }
        let dek_start = kek_end + 2;
        let dek_end = dek_start
            .checked_add(dek_len)
            .ok_or(EnvelopeError::Malformed("wrapped DEK overflow"))?;
        let wrapped_dek = bytes
            .get(dek_start..dek_end)
            .ok_or(EnvelopeError::Malformed("truncated wrapped DEK"))?
            .to_vec();
        let ciphertext = bytes
            .get(dek_end..)
            .ok_or(EnvelopeError::Malformed("missing ciphertext"))?;
        if ciphertext.len() < NONCE_LEN + TAG_LEN {
            return Err(EnvelopeError::Malformed("truncated ciphertext"));
        }
        Ok(Self {
            kek_id,
            wrapped_dek,
            ciphertext: ciphertext.to_vec(),
        })
    }
}

impl fmt::Debug for EncryptedField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedField")
            .field("kek_id", &self.kek_id)
            .field("wrapped_dek_len", &self.wrapped_dek.len())
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx<'a>(tenant: u8, row_id: &'a str) -> RowContext<'a> {
        let mut b = [tenant; 16];
        b[6] = 0x70 | (tenant & 0x0f);
        b[8] = 0x80 | (tenant & 0x3f);
        RowContext {
            tenant_id: TenantId(crate::events::Uuid7::from_bytes(b).unwrap()),
            table: "webhook_endpoint",
            column: "signing_secret",
            row_id,
        }
    }

    #[test]
    fn seal_encode_decode_open_round_trip() {
        let kek1 = KekId::new("kek-2026-11").unwrap();
        let provider = SoftwareKekProvider::generate(kek1.clone()).unwrap();
        let row = ctx(1, "row-001");
        let secret = b"whsec_canary_secret_payload";

        let sealed = EncryptedField::seal(&row, secret, &provider).unwrap();
        assert_eq!(sealed.kek_id(), &kek1);
        let bytes = sealed.encode();
        let decoded = EncryptedField::decode(&bytes).unwrap();
        assert_eq!(decoded, sealed);

        let opened = decoded.open(&row, &provider).unwrap();
        assert_eq!(&opened[..], secret);
    }

    #[test]
    fn aad_blocks_cross_tenant_table_column_and_row_transplant() {
        let provider = SoftwareKekProvider::generate(KekId::new("kek-1").unwrap()).unwrap();
        let row = ctx(1, "row-a");
        let sealed = EncryptedField::seal(&row, b"secret", &provider).unwrap();

        let other_tenant = ctx(2, "row-a");
        assert_eq!(
            sealed.open(&other_tenant, &provider).unwrap_err(),
            EnvelopeError::Authentication
        );
        let other_row = ctx(1, "row-b");
        assert_eq!(
            sealed.open(&other_row, &provider).unwrap_err(),
            EnvelopeError::Authentication
        );
        let other_col = RowContext {
            column: "other_secret",
            ..row
        };
        assert_eq!(
            sealed.open(&other_col, &provider).unwrap_err(),
            EnvelopeError::Authentication
        );
        let other_table = RowContext {
            table: "sso_client",
            ..row
        };
        assert_eq!(
            sealed.open(&other_table, &provider).unwrap_err(),
            EnvelopeError::Authentication
        );
    }

    #[test]
    fn kek_rotation_rewraps_without_reencrypting_payload() {
        let kek1 = KekId::new("kek-v1").unwrap();
        let kek2 = KekId::new("kek-v2").unwrap();
        let mut provider = SoftwareKekProvider::generate(kek1.clone()).unwrap();
        let row = ctx(9, "row-42");

        let v1 = EncryptedField::seal(&row, b"my-integration-key", &provider).unwrap();
        let original_ciphertext = v1.ciphertext.clone();

        let mut next_key = [0u8; 32];
        crypto::random(&mut next_key).unwrap();
        provider.rotate(kek2.clone(), &next_key).unwrap();

        let v2 = v1.rewrap(&row, &provider).unwrap();
        assert_eq!(v2.kek_id(), &kek2);
        assert_eq!(v2.ciphertext, original_ciphertext);

        // Retiring the old KEK still allows v2 to open, while v1 fails cleanly.
        assert!(provider.retire(&kek1).unwrap());
        assert_eq!(
            &v2.open(&row, &provider).unwrap()[..],
            b"my-integration-key"
        );
        assert!(matches!(
            v1.open(&row, &provider),
            Err(EnvelopeError::UnknownKek(_))
        ));
    }

    #[test]
    fn enforces_adr_0017_kek_seal_limit() {
        let kek1 = KekId::new("kek-limited").unwrap();
        let mut provider = SoftwareKekProvider::generate(kek1.clone()).unwrap();
        provider.set_limit_for_test(&kek1, 2);
        let row = ctx(1, "r1");

        // Oversized plaintext fails before consuming a KEK seal.
        let huge = vec![0u8; MAX_FIELD_LEN];
        assert!(matches!(
            EncryptedField::seal(&row, &huge, &provider),
            Err(EnvelopeError::Malformed(_))
        ));

        assert!(EncryptedField::seal(&row, b"a", &provider).is_ok());
        assert!(EncryptedField::seal(&row, b"b", &provider).is_ok());
        assert_eq!(
            EncryptedField::seal(&row, b"c", &provider).unwrap_err(),
            EnvelopeError::SealLimitReached("kek-limited".to_owned())
        );
    }

    #[test]
    fn rotate_rejects_reused_key_material() {
        let key = [0x42u8; 32];
        let mut provider = SoftwareKekProvider::new(KekId::new("kek-a").unwrap(), &key).unwrap();
        assert!(matches!(
            provider.rotate(KekId::new("kek-b").unwrap(), &key),
            Err(EnvelopeError::Backend(_))
        ));
    }

    #[test]
    fn debug_never_leaks_key_or_plaintext() {
        let provider = SoftwareKekProvider::generate(KekId::new("kek-dbg").unwrap()).unwrap();
        let row = ctx(1, "r1");
        let sealed = EncryptedField::seal(&row, b"canary-plaintext-999", &provider).unwrap();
        let dbg_p = format!("{provider:?}");
        let dbg_s = format!("{sealed:?}");
        assert!(!dbg_p.contains("canary"));
        assert!(!dbg_s.contains("canary"));
        assert!(dbg_p.contains("kek-dbg"));
        assert!(dbg_s.contains("kek-dbg"));
    }
}
