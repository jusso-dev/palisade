//! Device secrets in protected storage (#220): the policy cache's record
//! key (#225, ADR 0007), generated once per device and sealed by the
//! platform [`Protector`] (machine-scope DPAPI on Windows) in the agent's
//! SYSTEM-only data folder.
//!
//! A key file that exists but does not unseal is an error, never a reason
//! to make a new key: a new key would make every anti-rollback record copy
//! read as corrupt, which is what an attacker who deletes the file would
//! want to look like an accident. A missing file means a key was never
//! made, and one is.
//!
//! The device key's protection is already the identity file's
//! (`comms::identity`, sealed by the same protector). A TPM-backed key
//! through NCrypt, behind the same `LeafKey` signing call, is left for a
//! later change.

#![forbid(unsafe_code)]

use std::{io, path::Path};

use palisade_proto::policy_bundle::record::RecordKey;
use zeroize::Zeroizing;

use crate::policy_cache::{FileSlot, Protector, RecordSlot};

/// The protection purpose of the record key.
pub const RECORD_KEY_PURPOSE: &[u8] = b"palisade-record-key-v1";
/// The record key file's name in the data folder.
pub const RECORD_KEY_FILE: &str = "record.key";

/// The device's record key, made and sealed on first use.
///
/// # Errors
///
/// The I/O or protection error, or [`io::ErrorKind::InvalidData`] for a
/// key file that does not unseal or has the wrong length.
pub fn record_key(dir: &Path, protector: &dyn Protector) -> io::Result<RecordKey> {
    let slot = FileSlot::new(dir.join(RECORD_KEY_FILE))?;
    load_or_make(&slot, protector, fill_random)
}

fn fill_random(out: &mut [u8]) -> io::Result<()> {
    crate::comms::tls::provider()
        .secure_random
        .fill(out)
        .map_err(|_| io::Error::other("the secure random source failed"))
}

fn load_or_make(
    slot: &dyn RecordSlot,
    protector: &dyn Protector,
    random: impl Fn(&mut [u8]) -> io::Result<()>,
) -> io::Result<RecordKey> {
    if let Some(sealed) = slot.read()? {
        let plain = Zeroizing::new(protector.unprotect(&sealed, RECORD_KEY_PURPOSE)?);
        let key: &[u8; 32] = plain.as_slice().try_into().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "the record key is malformed")
        })?;
        return Ok(RecordKey::from_bytes(key));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    random(key.as_mut_slice())?;
    slot.write(&protector.protect(key.as_slice(), RECORD_KEY_PURPOSE)?)?;
    Ok(RecordKey::from_bytes(&key))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use palisade_proto::policy_bundle::{Scope, Target, record::Record};

    use super::*;
    use crate::policy_cache::MemoryProtector;

    #[derive(Debug, Default)]
    struct Mem(std::sync::Mutex<Option<Vec<u8>>>);

    impl RecordSlot for Mem {
        fn read(&self) -> io::Result<Option<Vec<u8>>> {
            Ok(self.0.lock().unwrap().clone())
        }

        fn write(&self, b: &[u8]) -> io::Result<()> {
            *self.0.lock().unwrap() = Some(b.to_vec());
            Ok(())
        }
    }

    fn target() -> Target {
        let mut b = [1u8; 16];
        b[6] = 0x71;
        b[8] = 0x81;
        let id = palisade_proto::events::Uuid7::from_bytes(b).unwrap();
        Target {
            tenant: palisade_proto::events::TenantId(id),
            scope: Scope::Group(id),
        }
    }

    #[test]
    fn the_key_is_made_once_sealed_and_then_reused() {
        let slot = Mem::default();
        let p = MemoryProtector::new().unwrap();
        let first = load_or_make(&slot, &p, |b| {
            b.fill(7);
            Ok(())
        })
        .unwrap();
        let sealed = slot.0.lock().unwrap().clone().unwrap();
        assert!(!sealed.windows(32).any(|w| w == [7; 32]));
        // The second call must not draw new randomness.
        let second = load_or_make(&slot, &p, |_| Err(io::Error::other("no"))).unwrap();
        let record = Record::new(target(), 3, None).unwrap().seal(&first);
        assert!(Record::unseal(&record, &second, target()).is_ok());
        assert!(!format!("{second:?}").contains('7'));
    }

    #[test]
    fn a_key_that_does_not_unseal_is_an_error_not_a_new_key() {
        let slot = Mem::default();
        let p = MemoryProtector::new().unwrap();
        load_or_make(&slot, &p, |b| {
            b.fill(1);
            Ok(())
        })
        .unwrap();
        let other = MemoryProtector::new().unwrap();
        assert!(load_or_make(&slot, &other, |_| Ok(())).is_err());
        // A blob of the wrong length.
        slot.write(&p.protect(&[1; 16], RECORD_KEY_PURPOSE).unwrap())
            .unwrap();
        assert_eq!(
            load_or_make(&slot, &p, |_| Ok(())).err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
        // A random source that fails makes nothing.
        let empty = Mem::default();
        assert!(load_or_make(&empty, &p, |_| Err(io::Error::other("rng"))).is_err());
        assert!(empty.0.lock().unwrap().is_none());
    }

    #[test]
    fn the_file_store_round_trips() {
        let dir = std::env::temp_dir().join(format!("palisade-record-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = Arc::new(MemoryProtector::new().unwrap());
        let a = record_key(&dir, p.as_ref()).unwrap();
        let b = record_key(&dir, p.as_ref()).unwrap();
        let sealed = Record::new(target(), 1, None).unwrap().seal(&a);
        assert!(Record::unseal(&sealed, &b, target()).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
