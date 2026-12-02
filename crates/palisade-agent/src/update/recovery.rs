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

/// Both the detached helper and the installed MSI action enter here. The MSI
/// supplies its own OriginalDatabase path. No credential or expected digest
/// is passed through a public MSI property.
pub(super) fn authorize(
    dir: &Path,
    transaction: Uuid7,
    receipt_required: bool,
    database: &Path,
    services: &impl super::ServiceOps,
    verifier: &impl super::PackageVerifier,
) -> Result<(), String> {
    use super::{RollbackCache, TransactionJournal, TransactionPhase, file_digests};
    use palisade_proto::update::Arch;
    let journal = TransactionJournal::in_dir(dir);
    let _phase = journal.phase_lock().map_err(|e| e.to_string())?;
    match journal.lock() {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
        _ => return Err("rollback helper does not own the transaction".into()),
    }
    let tx = journal
        .load()
        .map_err(|e| e.to_string())?
        .ok_or("missing recovery journal")?;
    let scope = tx
        .recovery_scope
        .ok_or("unsupported recovery: missing release scope")?;
    let prior = tx
        .rollback_manifest
        .as_ref()
        .ok_or("missing rollback release")?;
    let pin = tx
        .publisher_pin
        .as_ref()
        .filter(|p| p.require_sha2 && p.is_configured())
        .ok_or("missing recovery publisher policy")?;
    if !matches!(tx.phase, TransactionPhase::RollingBack { .. })
        || transaction != scope.transaction
        || scope.source.version != tx.to_version
        || scope.source.sha256 != tx.package_sha256
        || scope.destination != prior.into()
        || Some(scope.arch) != Arch::current()
        || scope.source.version <= scope.destination.version
    {
        return Err("recovery transaction or release mismatch".into());
    }
    let path = RollbackCache::new(dir)
        .verified_previous(prior, tx.from_version, Some(scope.arch))
        .map_err(|e| e.to_string())?;
    if path.canonicalize().map_err(|e| e.to_string())?
        != database.canonicalize().map_err(|e| e.to_string())?
    {
        return Err("installer database differs from verified cached MSI".into());
    }
    let candidate = file_digests(&tx.staged_msi).map_err(|e| e.to_string())?;
    if candidate.sha256 != scope.source.sha256 || candidate.sha512 != scope.source.sha512 {
        return Err("candidate MSI differs from signed release".into());
    }
    let source = verifier
        .verify_package(&tx.staged_msi, pin)
        .map_err(|e| e.to_string())?;
    let dest = verifier
        .verify_package(&path, pin)
        .map_err(|e| e.to_string())?;
    dest.recovery_msi(tx.from_version, scope.arch)?;
    if !services.matches_installed_msi(source.recovery_msi(tx.to_version, scope.arch)?) {
        return Err("installed candidate differs from signed release MSI".into());
    }
    services.redeem_recovery(
        dir,
        tx.rollout.ok_or("missing recovery rollout")?,
        &scope,
        crate::tamper::state::JournalRecovery {
            instance: tx
                .recovery_instance
                .ok_or("unsupported recovery: journal lacks an attempt identity")?,
            receipt_required,
        },
    )
}

/// Opens protected device state on each call, including the MSI-side retry.
#[cfg(any(windows, test))]
pub(super) fn redeem_sealed(
    dir: &Path,
    rollout: Uuid7,
    scope: &palisade_proto::pki::unlock::recovery::RecoveryScope,
    journal: crate::tamper::state::JournalRecovery,
    protector: impl Fn() -> Box<dyn Protector>,
    clock: &dyn palisade_core::platform::Clock,
    enrolled: impl FnOnce(
        palisade_proto::events::Timestamp,
    ) -> io::Result<Option<crate::tamper::redeem::Device>>,
) -> io::Result<()> {
    use palisade_proto::pki::unlock::recovery::rollout_transaction;
    let grant = RecoveryGrant::load(dir, scope.transaction, protector().as_ref())?
        .ok_or_else(|| io::Error::other("missing sealed recovery approval"))?;
    let store = crate::tamper::StateStore::in_dir(dir, protector())?;
    store.check_recovery(
        grant.text()?,
        scope,
        clock,
        |at| {
            let device =
                enrolled(at)?.ok_or_else(|| io::Error::other("recovery requires enrollment"))?;
            if rollout_transaction(rollout, device.device) != scope.transaction {
                return Err(io::Error::other(
                    "recovery rollout differs from device transaction",
                ));
            }
            Ok(device)
        },
        Some(journal),
    )?;
    Ok(())
}
