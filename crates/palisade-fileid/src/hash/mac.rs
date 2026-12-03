//! HMAC-SHA-256 wrapper for hash cache record authentication (ADR 0008).

#![forbid(unsafe_code)]

use std::fmt;

use ring::hmac;

/// Length of an HMAC-SHA-256 record tag in bytes.
pub const MAC_LEN: usize = 32;
/// Minimum accepted MAC key length in bytes.
pub const MIN_KEY_LEN: usize = 32;

/// Key authenticating persisted hash cache records (`Debug` redacts it).
#[derive(Clone)]
pub struct MacKey(hmac::Key);

impl MacKey {
    /// Builds a key from raw bytes of at least [`MIN_KEY_LEN`] bytes.
    pub fn new(bytes: &[u8]) -> Result<Self, MacKeyTooShort> {
        if bytes.len() < MIN_KEY_LEN {
            return Err(MacKeyTooShort { len: bytes.len() });
        }
        Ok(Self(hmac::Key::new(hmac::HMAC_SHA256, bytes)))
    }

    pub(crate) fn tag(&self, data: &[u8]) -> [u8; MAC_LEN] {
        let tag = hmac::sign(&self.0, data);
        let mut out = [0_u8; MAC_LEN];
        out.copy_from_slice(tag.as_ref());
        out
    }

    pub(crate) fn verify(&self, data: &[u8], tag: &[u8]) -> bool {
        hmac::verify(&self.0, data, tag).is_ok()
    }
}

impl fmt::Debug for MacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MacKey(..)")
    }
}

/// Error returned when a MAC key is shorter than [`MIN_KEY_LEN`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacKeyTooShort {
    /// Supplied key length in bytes.
    pub len: usize,
}

crate::impl_display_error!(MacKeyTooShort => {
    Self { len } => "a hash cache MAC key must be at least {MIN_KEY_LEN} bytes, got {len}";
});
