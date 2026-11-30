//! Shared secret-handling primitives (#227):
//!
//! - [`token`]: admin API tokens (`pal_<env>_<8-char id>_<32-byte base62>`),
//!   strict `Authorization` header parsing and constant-time hash checks.
//! - [`envelope`]: row-level AES-256-GCM envelope encryption (ADR 0017) with
//!   per-row DEKs, table/column/row AAD and KEK rotation via re-wrap.
//! - [`constant_time_eq`] and [`sha256_hex`]: thin wrappers over the crate's
//!   `crypto` module so call sites never import `ring` directly (ADR 0017).

#![forbid(unsafe_code)]

pub mod envelope;
pub mod token;

use crate::events::Sha256Hex;
use crate::pki::crypto;

/// Compares two byte slices in constant time.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    crypto::constant_time_eq(a, b)
}

/// SHA-256 of `data`, as a lowercase hex digest.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> Sha256Hex {
    Sha256Hex::from_bytes(crypto::sha256(data))
}
