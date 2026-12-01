//! The Windows inventory backend: each fixed NTFS or ReFS volume's master
//! file table and change journal (`palisade_fileid::win::journal`), and
//! identities computed by `palisade_fileid` (#55).
//!
//! Every file is reached by its ID, never by a path a user could swap
//! (T-agent-13). Paths come from the opened handle's own final path, and an
//! identity is kept only if the file it describes has the ID that was
//! asked for.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::Path;

use palisade_core::platform::Clock as _;
use palisade_fileid::fsctx::ntfs::JournalData;
use palisade_fileid::hash::{HashPurpose, skip_for_inventory};
use palisade_fileid::identity::{
    ContentReadBudget, Field, IdentifyError, IdentityContext, Tier, Tiers, identify_open,
    identify_open_with_read_budget,
};
use palisade_fileid::win::journal::JournalVolume;
use palisade_fileid::win::links::{final_path_of, open_link_itself, read_meta};

use super::changes_from_journal;
use super::engine::{Identified, Identifier, Listed, SourceError, VolumeSource};
use super::entry::{EntryKey, IdentitySummary};
use super::scope::{InventoryScope, VolumeScope};
use super::store::JournalCursor;
use super::subsystem::{Volume, VolumeProvider};
use super::track::Change;
use crate::platform::SystemClock;

#[cfg(test)]
mod tests;

/// `ERROR_JOURNAL_DELETE_IN_PROGRESS`.
const JOURNAL_DELETE_IN_PROGRESS: i32 = 1178;
/// `ERROR_JOURNAL_NOT_ACTIVE`.
const JOURNAL_NOT_ACTIVE: i32 = 1179;
/// `ERROR_JOURNAL_ENTRY_DELETED`.
const JOURNAL_ENTRY_DELETED: i32 = 1181;

/// The fixed volumes with drive letters, by their volume GUID path.
#[derive(Debug, Default, Clone, Copy)]
pub struct FixedVolumes;

impl VolumeProvider for FixedVolumes {
    fn volumes(&self, scope: &InventoryScope) -> Vec<Volume> {
        let mut roots = BTreeMap::new();
        for letter in 'A'..='Z' {
            let root = format!(r"{letter}:\");
            let Ok(dir) = open_link_itself(Path::new(&root)) else {
                continue;
            };
            let info = palisade_fileid::win::volume::read_volume(&dir);
            let location = info.location_class();
            let fixed = matches!(
                location,
                palisade_fileid::fsctx::volume::LocationClass::OsVolume
                    | palisade_fileid::fsctx::volume::LocationClass::OtherFixed
            );
            let wanted = match scope.volumes {
                VolumeScope::OsOnly => info.is_os_volume == Some(true),
                VolumeScope::AllFixed => fixed,
                VolumeScope::AllFixedAndRemovable => {
                    fixed || location == palisade_fileid::fsctx::volume::LocationClass::Removable
                }
                VolumeScope::Custom => false,
            };
            if !wanted || info.supports_usn != Some(true) {
                continue;
            }
            let Some(serial) = read_meta(&dir).ok().and_then(|m| m.volume_serial) else {
                continue;
            };
            match JournalVolume::of_file(&dir) {
                Ok(v) => {
                    roots
                        .entry(v.root().to_owned())
                        .or_insert((v, serial, fixed));
                }
                Err(e) => {
                    tracing::warn!(%root, error = %e, "cannot open the volume for the inventory")
                }
            }
        }
        roots
            .into_values()
            .map(|(v, serial, fixed_volume)| {
                let v = std::sync::Arc::new(v);
                Volume {
                    source: Box::new(JournalSource {
                        volume: std::sync::Arc::clone(&v),
                        serial,
                        fixed_volume,
                    }),
                    identifier: Box::new(FileidIdentifier { volume: v }),
                }
            })
            .collect()
    }
}

/// One volume's journal and file table.
struct JournalSource {
    volume: std::sync::Arc<JournalVolume>,
    serial: u64,
    fixed_volume: bool,
}

fn other(e: &std::io::Error) -> SourceError {
    SourceError::Other(e.to_string())
}

impl VolumeSource for JournalSource {
    fn serial(&self) -> u64 {
        self.serial
    }

    fn is_fixed_volume(&self) -> Option<bool> {
        Some(self.fixed_volume)
    }

    fn journal(&mut self) -> Result<Option<JournalData>, SourceError> {
        match self.volume.query() {
            Ok(j) => Ok(Some(j)),
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(JOURNAL_NOT_ACTIVE | JOURNAL_DELETE_IN_PROGRESS)
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(other(&e)),
        }
    }

    fn list(
        &mut self,
        start: u64,
        high_usn: i64,
    ) -> Result<Option<(u64, Vec<Listed>)>, SourceError> {
        let Some((next, records)) = self
            .volume
            .enumerate(start, high_usn)
            .map_err(|e| other(&e))?
        else {
            return Ok(None);
        };
        let listed = records
            .into_iter()
            .map(|r| {
                // The path is read from the file's own handle, opened by
                // ID; a file that cannot be opened is listed without one
                // and skipped.
                let path = self
                    .volume
                    .open_entry_by_id(r.file_reference)
                    .ok()
                    .and_then(|f| final_path_of(&f).ok())
                    .map(|p| p.to_win32_string());
                Listed {
                    file_id: r.file_reference,
                    path,
                    directory: r.is_directory(),
                }
            })
            .collect();
        Ok(Some((next, listed)))
    }

    fn changes(&mut self, cursor: JournalCursor) -> Result<(i64, Vec<Change>), SourceError> {
        match self.volume.read(cursor.journal_id, cursor.next_usn) {
            Ok((next, records)) => Ok((
                next,
                records
                    .iter()
                    .filter_map(|r| changes_from_journal(self.serial, r))
                    .collect(),
            )),
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(JOURNAL_ENTRY_DELETED | JOURNAL_NOT_ACTIVE | JOURNAL_DELETE_IN_PROGRESS)
                ) =>
            {
                Err(SourceError::CursorLost)
            }
            Err(e) => Err(other(&e)),
        }
    }

    fn resolve(&mut self, file_id: [u8; 16]) -> Option<String> {
        let f = self.volume.open_entry_by_id(file_id).ok()?;
        final_path_of(&f).ok().map(|p| p.to_win32_string())
    }
}

/// Identifies files through `palisade_fileid`, after opening them by ID.
struct FileidIdentifier {
    volume: std::sync::Arc<JournalVolume>,
}

impl Identifier for FileidIdentifier {
    fn identify(&mut self, key: EntryKey) -> Identified {
        self.identity(key, None).unwrap_or(Identified::Deferred)
    }

    fn identify_for_scan(
        &mut self,
        key: EntryKey,
        budget: &mut dyn ContentReadBudget,
    ) -> Option<Identified> {
        self.identity(key, Some(budget))
    }
}

impl FileidIdentifier {
    fn identity(
        &self,
        key: EntryKey,
        budget: Option<&mut dyn ContentReadBudget>,
    ) -> Option<Identified> {
        let mut file = match self.volume.open_file_by_id(key.file_id) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(Identified::Gone),
            Err(e) => return Some(Identified::Unreadable(e.to_string())),
        };
        // Leave cloud placeholders unhydrated.
        match read_meta(&file) {
            Ok(m) if skip_for_inventory(m.attributes.0, HashPurpose::Inventory).is_some() => {
                return Some(Identified::Deferred);
            }
            Ok(_) => {}
            Err(e) => return Some(Identified::Unreadable(e.to_string())),
        }
        let path = match final_path_of(&file) {
            Ok(p) => p.to_win32_string(),
            Err(e) => return Some(Identified::Unreadable(e.to_string())),
        };
        // The trust anchors and catalogs come with the policy cache (#61);
        // until then nothing is trusted, which only fails closed.
        let ctx = IdentityContext::untrusted(SystemClock.now_utc().unix_secs());
        let tiers = Tiers::only(Tier::Classify)
            .union(Tiers::only(Tier::Hash))
            .union(Tiers::only(Tier::Trust))
            .union(Tiers::only(Tier::Context));
        let result = match budget {
            Some(b) => identify_open_with_read_budget(Path::new(&path), &mut file, tiers, &ctx, b),
            None => identify_open(Path::new(&path), &mut file, tiers, &ctx),
        };
        let id = match result {
            Ok(id) => id,
            Err(IdentifyError::ReadPaused) => return None,
            Err(e) => return Some(Identified::Unreadable(e.to_string())),
        };
        // Check the reported ID before associating this identity with the entry.
        let want: String = key.file_id.iter().map(|b| format!("{b:02x}")).collect();
        let same = match &id.fs.file_id {
            Field::Computed(f) => f.file_id.as_deref() == Some(want.as_str()),
            _ => false,
        };
        if !same {
            return Some(Identified::Unreadable(
                "the path no longer names the file".into(),
            ));
        }
        drop(file);
        let user_writable = id.fs.user_writable.computed().map(|w| w.path_user_writable);
        Some(Identified::Known {
            summary: Box::new(IdentitySummary::from_identity(&id)),
            user_writable,
        })
    }
}
