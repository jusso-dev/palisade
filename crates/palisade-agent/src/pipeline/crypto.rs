//! Optional spool encryption-at-rest (#63, #18, ADR 0017).
//!
//! Uses [`palisade_proto::policy_bundle::at_rest::KeyRing`] (AES-256-GCM via
//! `ring`, OS random 96-bit nonces, 2^32 seal-count rotation, AAD binding the
//! key ID) so no extra crypto crate is introduced and ADR 0008 / ADR 0017
//! apply identically to the event spool and the policy cache.
//!
//! To keep high-rate event spooling fast without rewriting the protected
//! keyring file on every single record, [`SpoolCipher`] reserves seal counts
//! in batches ([`RESERVE_BATCH`]) and persists the updated keyring **before**
//! sealing any record in the batch (strictly preserving ADR 0017's
//! persist-before-seal invariant).

#![forbid(unsafe_code)]

use std::io;
use std::path::Path;
use std::sync::Arc;

use palisade_proto::policy_bundle::at_rest::KeyRing;
use zeroize::Zeroizing;

use crate::policy_cache::{FileSlot, Protector, RecordSlot};

/// DPAPI / protector domain purpose for the spool encryption keyring.
pub const SPOOL_KEYRING_PURPOSE: &[u8] = b"palisade-spool-keyring-v1";
/// File name of the protected spool keyring inside the spool directory.
pub const SPOOL_KEYRING_FILE: &str = "spool.keyring";
/// Number of AES-GCM seals reserved per keyring persistence write.
const RESERVE_BATCH: u64 = 1024;

/// AES-256-GCM record cipher for optional spool encryption-at-rest (#63).
pub struct SpoolCipher {
    ring: KeyRing,
    backing: Option<(Box<dyn RecordSlot>, Arc<dyn Protector>)>,
    /// Remaining pre-reserved seals that have already been persisted.
    available: u64,
}

impl std::fmt::Debug for SpoolCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpoolCipher")
            .field("seals", &self.ring.seals())
            .field("persisted", &self.backing.is_some())
            .finish_non_exhaustive()
    }
}

impl SpoolCipher {
    /// Creates an in-memory cipher with a fresh random AES-256-GCM key (for
    /// memory spools and tests).
    ///
    /// # Errors
    ///
    /// If the OS secure random source fails.
    pub fn in_memory() -> io::Result<Self> {
        let ring = KeyRing::generate().map_err(io::Error::other)?;
        Ok(Self {
            ring,
            backing: None,
            available: 0,
        })
    }

    /// Loads or creates a persistent spool keyring in `dir`, protected by
    /// `protector` (machine-scope DPAPI on Windows).
    ///
    /// A keyring file that exists but cannot be unprotected or decoded fails
    /// closed rather than silently generating a new key.
    ///
    /// # Errors
    ///
    /// I/O, protection, decoding, or RNG failure.
    pub fn open(dir: &Path, protector: Arc<dyn Protector>) -> io::Result<Self> {
        let slot: Box<dyn RecordSlot> = Box::new(FileSlot::new(dir.join(SPOOL_KEYRING_FILE))?);
        Self::open_with_slot(slot, protector)
    }

    /// Loads or creates a persistent spool keyring backed by an arbitrary
    /// [`RecordSlot`].
    ///
    /// # Errors
    ///
    /// I/O, protection, decoding, or RNG failure.
    pub fn open_with_slot(
        slot: Box<dyn RecordSlot>,
        protector: Arc<dyn Protector>,
    ) -> io::Result<Self> {
        let ring = match slot.read()? {
            Some(sealed) => {
                let raw = Zeroizing::new(protector.unprotect(&sealed, SPOOL_KEYRING_PURPOSE)?);
                KeyRing::decode(&raw)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
            }
            None => {
                let ring = KeyRing::generate().map_err(io::Error::other)?;
                let raw = Zeroizing::new(ring.encode());
                let sealed = protector.protect(&raw, SPOOL_KEYRING_PURPOSE)?;
                slot.write(&sealed)?;
                ring
            }
        };
        Ok(Self {
            ring,
            backing: Some((slot, protector)),
            available: 0,
        })
    }

    /// Seals one spool record payload under AES-256-GCM.
    ///
    /// # Errors
    ///
    /// If reserving/persisting the keyring or encryption fails.
    pub fn seal(&mut self, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        if self.available == 0 {
            let batch = if self.backing.is_some() {
                RESERVE_BATCH
            } else {
                1
            };
            let mut reserved = 0u64;
            for _ in 0..batch {
                let rotated = self.ring.reserve().map_err(io::Error::other)?;
                if rotated {
                    // Rotation cleared earlier in-memory reservations; stop so
                    // this single reservation under the new key is persisted.
                    reserved = 1;
                    break;
                }
                reserved = reserved.saturating_add(1);
            }
            if let Some((slot, protector)) = &self.backing {
                let raw = Zeroizing::new(self.ring.encode());
                let sealed = protector.protect(&raw, SPOOL_KEYRING_PURPOSE)?;
                slot.write(&sealed)?;
            }
            self.available = reserved;
        }
        let sealed = self.ring.seal(plaintext).map_err(io::Error::other)?;
        self.available = self.available.saturating_sub(1);
        Ok(sealed)
    }

    /// Opens and authenticates one sealed spool record payload.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidData`] if the record is malformed, sealed under
    /// an unknown key, or fails GCM authentication.
    pub fn open_record(&self, sealed: &[u8]) -> io::Result<Vec<u8>> {
        self.ring
            .open(sealed)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_cache::MemoryProtector;

    #[test]
    fn spool_cipher_seals_opens_and_persists_across_restarts() {
        let dir =
            std::env::temp_dir().join(format!("palisade-spool-cipher-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let protector = Arc::new(MemoryProtector::new().unwrap());
        let mut cipher =
            SpoolCipher::open(&dir, Arc::clone(&protector) as Arc<dyn Protector>).unwrap();
        let plain = br#"{"event_type":"exec.decision","file":{"path":"C:\\secret.exe"}}"#;
        let sealed = cipher.seal(plain).unwrap();
        assert!(!sealed.windows(6).any(|w| w == b"secret"));
        assert_eq!(cipher.open_record(&sealed).unwrap(), plain);
        drop(cipher);

        // Reopen with the same protector: previously sealed records open cleanly.
        let reopened = SpoolCipher::open(&dir, protector as Arc<dyn Protector>).unwrap();
        assert_eq!(reopened.open_record(&sealed).unwrap(), plain);

        // Any tampered byte fails authentication.
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(reopened.open_record(&tampered).is_err());

        // Different protector cannot open the persisted keyring.
        let other = Arc::new(MemoryProtector::new().unwrap());
        assert!(SpoolCipher::open(&dir, other as Arc<dyn Protector>).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
