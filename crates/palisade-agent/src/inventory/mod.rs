//! The file inventory (#60): every executable-content file on the
//! endpoint's volumes, with its identity, first-seen, last-modified and
//! last-executed times, kept current from the change journal.
//!
//! - [`entry`]: the inventory record ([`entry::InvEntry`]) and its
//!   identity summary.
//! - [`scope`]: what the inventory covers, and the phase-1 prefilter by
//!   name.
//! - [`store`]: the storage trait (ADR 0007 leaves the backend to a spike)
//!   and an in-memory store.
//! - [`track`]: changes coalesced per file, applied to the entries, and
//!   what each needs next (identify, reassess the location).
//! - [`engine`]: the initial scan with checkpoints and a throttling seam
//!   (#65), journal polling, and reconciliation when the journal cursor is
//!   lost.
//! - [`files`]: the inventory as the file repository's file access (#64):
//!   content hashes to offer, records to upload, files to read.
//! - [`subsystem`]: the `inventory` subsystem, over the volumes a
//!   [`subsystem::VolumeProvider`] gives: on Windows every fixed NTFS or
//!   ReFS volume, read by file ID through `palisade_fileid::win::journal`.
//!
//! [`changes_from_journal`] turns change-journal records
//! (`palisade_fileid::fsctx::ntfs`, read by `palisade_fileid::win::journal`
//! on Windows) into [`track::Change`]s.

#![forbid(unsafe_code)]

pub mod consistency;
pub mod drivers;
pub mod engine;
pub mod entry;
pub mod files;
pub mod scope;
pub mod software;
pub mod store;
pub mod subsystem;
pub mod track;
pub mod watch;
#[cfg(windows)]
mod windows;

use palisade_fileid::authenticode::{RevocationSet, TrustConfig, ValidityPolicy};
use palisade_fileid::fsctx::AdminSids;
use palisade_fileid::fsctx::ntfs::{JournalRecord, reason};
use palisade_fileid::hash::{AlgorithmSet, HashOptions};
use palisade_fileid::identity::{IdentityContext, ProtectedList};

use entry::EntryKey;
use track::{Change, ChangeFlags};

/// The largest file a scan reads into memory. A larger one still gets its
/// kind and hashes, which are streamed, but no signer.
///
/// The file being read counts towards the agent's memory, and above
/// `memory_hard_mb` the scan pauses and starts the file again. A file that
/// cannot fit would stop the scan for good.
const SCAN_MAX_IN_MEMORY: u64 = 128 * 1024 * 1024;

/// Owned trust anchors, revocation, admin SIDs, and hash limits snapshotted
/// from the active [`crate::policy_cache::PolicyCache`] for inventory file
/// identification (#60, #61).
pub(crate) struct ResolvedIdentityEnv {
    code_trust: TrustConfig,
    tsa_trust: TrustConfig,
    revocation: RevocationSet,
    validity: ValidityPolicy,
    protected: ProtectedList,
    admin_sids: Option<AdminSids>,
    hash_options: HashOptions,
    now_secs: i64,
}

impl ResolvedIdentityEnv {
    /// Snapshots active policy trust anchors, admin SIDs, and hash size limits.
    /// When `cache` is `None` (or the policy defines no `file_signing` roots),
    /// trust anchors remain empty (fail closed).
    pub(crate) fn from_cache(
        cache: Option<&crate::policy_cache::PolicyCache>,
        now_secs: i64,
    ) -> Self {
        let mut code_trust = TrustConfig::default();
        let mut tsa_trust = TrustConfig::default();
        let mut revocation = RevocationSet::default();
        let mut validity = ValidityPolicy::default();
        let mut admin_sids = None;
        let mut hash_options = HashOptions::default();

        if let Some(cache) = cache {
            let active = cache.current();
            if let Some(sig) = active.file_signing.as_deref() {
                code_trust = sig.trust.clone();
                tsa_trust = sig.tsa_trust.clone();
                revocation = sig.revocation.clone();
                validity = sig.policy.clone();
            }
            let snapshot = active.policy();
            let settings = &snapshot.policy().document().policy.settings;
            if let Ok(sids) = crate::facts::admin_sids_from_policy(settings) {
                admin_sids = Some(sids);
            }
            if let Some(max_size) = settings
                .inventory
                .as_ref()
                .and_then(|inv| inv.max_file_size_for_hash)
            {
                hash_options.max_hash_size = max_size;
            }
        }

        Self {
            code_trust,
            tsa_trust,
            revocation,
            validity,
            protected: ProtectedList::default(),
            admin_sids,
            hash_options,
            now_secs,
        }
    }

    pub(crate) fn context(&self) -> IdentityContext<'_> {
        IdentityContext {
            code_trust: &self.code_trust,
            tsa_trust: &self.tsa_trust,
            catalogs: None,
            revocation: &self.revocation,
            validity: &self.validity,
            now: self.now_secs,
            clock_floor: None,
            protected: &self.protected,
            known_folders: None,
            flat_algorithms: AlgorithmSet::default(),
            hash_options: self.hash_options,
            max_in_memory: SCAN_MAX_IN_MEMORY,
            content_rules: None,
            admin_sids: self.admin_sids.as_ref(),
        }
    }
}

/// The change one journal record reports, on the volume `volume_serial`.
/// The path is left for the caller to resolve from the parent reference,
/// and is `None` here. A rename's old-name record is not a change of its
/// own: the new-name record that follows carries it. Returns `None` for
/// records with nothing the inventory tracks.
#[must_use]
pub fn changes_from_journal(volume_serial: u64, record: &JournalRecord) -> Option<Change> {
    let mapping = [
        (reason::FILE_CREATE, ChangeFlags::CREATED),
        (reason::CONTENT, ChangeFlags::CONTENT),
        (reason::RENAME_NEW_NAME, ChangeFlags::RENAMED),
        (reason::FILE_DELETE, ChangeFlags::DELETED),
        (reason::SECURITY_CHANGE, ChangeFlags::SECURITY),
        (
            reason::BASIC_INFO_CHANGE
                | reason::COMPRESSION_CHANGE
                | reason::ENCRYPTION_CHANGE
                | reason::OBJECT_ID_CHANGE
                | reason::INDEXABLE_CHANGE
                | reason::INTEGRITY_CHANGE,
            ChangeFlags::BASIC_INFO,
        ),
        (reason::CLOSE, ChangeFlags::CLOSED),
    ];
    let flags = mapping
        .iter()
        .filter(|(mask, _)| record.has_any(*mask))
        .fold(ChangeFlags::NONE, |acc, (_, f)| acc | *f);
    if flags == ChangeFlags::NONE {
        return None;
    }
    Some(Change {
        key: EntryKey {
            volume_serial,
            file_id: record.file_reference,
        },
        flags,
        directory: record.is_directory(),
        path: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(reason: u32, attributes: u32) -> JournalRecord {
        JournalRecord {
            major_version: 3,
            file_reference: [4; 16],
            parent_reference: [5; 16],
            usn: 1,
            timestamp: 0,
            reason,
            source_info: 0,
            security_id: 0,
            attributes,
            name: "a.exe".into(),
            name_lossy: false,
        }
    }

    #[test]
    fn a_file_being_scanned_fits_between_the_memory_budgets() {
        use crate::perf::Budgets;
        use crate::profile::DeviceClass;
        for class in [
            DeviceClass::Workstation,
            DeviceClass::Server,
            DeviceClass::MultiSession,
        ] {
            let b = Budgets::for_class(class);
            let room = u64::from(b.memory_hard_mb - b.memory_soft_mb) * 1024 * 1024;
            assert!(super::SCAN_MAX_IN_MEMORY < room, "{class:?}");
        }
    }

    #[test]
    fn journal_reasons_map_to_changes() {
        let c = changes_from_journal(9, &record(reason::FILE_CREATE | reason::DATA_EXTEND, 0x20))
            .unwrap();
        assert_eq!(
            c.key,
            EntryKey {
                volume_serial: 9,
                file_id: [4; 16]
            }
        );
        assert!(
            c.flags
                .contains(ChangeFlags::CREATED | ChangeFlags::CONTENT)
        );
        assert!(!c.directory && c.path.is_none());
        for (r, f) in [
            (reason::DATA_OVERWRITE, ChangeFlags::CONTENT),
            (reason::STREAM_CHANGE, ChangeFlags::CONTENT),
            (reason::HARD_LINK_CHANGE, ChangeFlags::CONTENT),
            (reason::REPARSE_POINT_CHANGE, ChangeFlags::CONTENT),
            (reason::RENAME_NEW_NAME, ChangeFlags::RENAMED),
            (reason::FILE_DELETE, ChangeFlags::DELETED),
            (reason::SECURITY_CHANGE, ChangeFlags::SECURITY),
            (reason::BASIC_INFO_CHANGE, ChangeFlags::BASIC_INFO),
            (reason::ENCRYPTION_CHANGE, ChangeFlags::BASIC_INFO),
            (reason::CLOSE, ChangeFlags::CLOSED),
        ] {
            assert_eq!(
                changes_from_journal(1, &record(r, 0)).unwrap().flags,
                f,
                "{r:#x}"
            );
        }
        assert!(
            changes_from_journal(1, &record(reason::SECURITY_CHANGE, 0x10))
                .unwrap()
                .directory
        );
        // The old name of a rename, alone, is not a change.
        assert_eq!(
            changes_from_journal(1, &record(reason::RENAME_OLD_NAME, 0)),
            None
        );
        assert_eq!(changes_from_journal(1, &record(0, 0)), None);
    }
}
