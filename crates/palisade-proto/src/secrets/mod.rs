//! Shared secret-handling primitives (#227).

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
