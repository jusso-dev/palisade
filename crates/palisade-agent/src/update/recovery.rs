//! Enrolled delivery and sealed handoff of a transaction-bound recovery grant.

use std::{fs, io, path::Path};

use palisade_proto::events::Uuid7;

use crate::policy_cache::{FileSlot, Protector, RecordSlot};
use crate::tamper::memory::LockedSecret;

const FILE: &str = "recovery.grant";

/// Opaque credential bytes. Debug and errors must never include the body.
#[derive(Debug)]
pub struct RecoveryGrant(LockedSecret);

impl RecoveryGrant {
    /// Takes ownership of the bounded response from the mTLS transport.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(LockedSecret::new(bytes))
    }

    /// Exposes the envelope only for the v2 verifier.
    pub fn text(&self) -> io::Result<&str> {
        std::str::from_utf8(self.0.expose()).map_err(|_| io::Error::other("invalid recovery grant"))
    }

    fn purpose(transaction: Uuid7) -> Vec<u8> {
        let mut purpose = b"palisade-update-recovery-grant-v2".to_vec();
        purpose.extend_from_slice(transaction.as_bytes());
        purpose
    }

    pub(super) fn save(
        &self,
        data_dir: &Path,
        transaction: Uuid7,
        protector: &dyn Protector,
    ) -> io::Result<()> {
        let sealed = protector.protect(self.0.expose(), &Self::purpose(transaction))?;
        FileSlot::new(data_dir.join("update").join(FILE))?.write(&sealed)
    }

    /// Opens the sealed grant from the protected agent data directory for
    /// independent verification and redemption by the helper.
    pub fn load(
        data_dir: &Path,
        transaction: Uuid7,
        protector: &dyn Protector,
    ) -> io::Result<Option<Self>> {
        let Some(sealed) = FileSlot::new(data_dir.join("update").join(FILE))?.read()? else {
            return Ok(None);
        };
        protector
            .unprotect(&sealed, &Self::purpose(transaction))
            .map(Self::new)
            .map(Some)
    }

    pub(super) fn clear(data_dir: &Path) -> io::Result<()> {
        match fs::remove_file(data_dir.join("update").join(FILE)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}
