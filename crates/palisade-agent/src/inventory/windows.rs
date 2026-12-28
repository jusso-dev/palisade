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
use std::fs::OpenOptions;
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::Path;

use palisade_core::platform::Clock as _;
use palisade_fileid::fsctx::ntfs::JournalData;
use palisade_fileid::fsctx::streams::{FsStreams, sniff_stream};
use palisade_fileid::fsctx::volume::LocationClass;
use palisade_fileid::hash::{HashPurpose, skip_for_inventory};
use palisade_fileid::identity::{
    ContentReadBudget, Field, IdentifyError, Tier, Tiers, identify_open,
    identify_open_with_read_budget,
};
use palisade_fileid::win::file::list_streams;
use palisade_fileid::win::journal::JournalVolume;
use palisade_fileid::win::links::{
    MAX_SNIFFED_STREAMS, final_path_of, open_link_itself, read_meta,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_OPEN_NO_RECALL, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_SEQUENTIAL_SCAN,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, SECURITY_ANONYMOUS,
    SECURITY_SQOS_PRESENT,
};

use super::ResolvedIdentityEnv;
use super::changes_from_journal;
use super::engine::{Identified, Identifier, Listed, SourceError, VolumeSource};
use super::entry::{Discovery, EntryKey, IdentitySummary, StreamSummary};
use super::scope::{InventoryScope, VolumeScope, should_scan_volume};
use super::store::JournalCursor;
use super::subsystem::{Volume, VolumeProvider};
use super::track::Change;
use super::watch::{DirectoryVolumeSource, PathIdentifier, WindowsDirectoryWatcher};
use crate::platform::SystemClock;
use crate::policy_cache::PolicyCache;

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

impl FixedVolumes {
    fn open_root(
        root: &str,
        drive_letter: Option<char>,
        initial_discovery: Discovery,
        policy_cache: Option<std::sync::Arc<PolicyCache>>,
    ) -> Option<Volume> {
        let dir = open_link_itself(Path::new(root)).ok()?;
        let info = palisade_fileid::win::volume::read_volume(&dir);
        let location = info.location_class();
        let fixed = matches!(
            location,
            LocationClass::OsVolume | LocationClass::OtherFixed
        );
        let serial = read_meta(&dir).ok().and_then(|m| m.volume_serial);

        if info.supports_usn == Some(true)
            && let Some(serial) = serial
            && let Ok(v) = JournalVolume::of_file(&dir)
        {
            let v = std::sync::Arc::new(v);
            return Some(Volume {
                source: Box::new(JournalSource {
                    volume: std::sync::Arc::clone(&v),
                    serial,
                    fixed_volume: fixed,
                    location_class: location,
                }),
                identifier: Box::new(FileidIdentifier {
                    volume: v,
                    policy_cache,
                }),
                watcher: None,
                drive_letter,
                initial_discovery,
            });
        }

        // Non-USN volume (FAT32, exFAT, etc.): directory walk + ReadDirectoryChangesW.
        Some(Volume {
            source: Box::new(DirectoryVolumeSource::new(
                root.to_owned(),
                serial,
                Some(fixed),
                location,
            )),
            identifier: Box::new(
                PathIdentifier::new(root.to_owned()).with_policy_cache(policy_cache),
            ),
            watcher: Some(Box::new(WindowsDirectoryWatcher::open(root.to_owned()))),
            drive_letter,
            initial_discovery,
        })
    }

    fn collect_volumes(
        scope: &InventoryScope,
        policy_cache: Option<std::sync::Arc<PolicyCache>>,
    ) -> Vec<Volume> {
        let mut usn_roots = BTreeMap::new();
        let mut out = Vec::new();
        for letter in 'A'..='Z' {
            let root = format!(r"{letter}:\");
            let Ok(dir) = open_link_itself(Path::new(&root)) else {
                continue;
            };
            let info = palisade_fileid::win::volume::read_volume(&dir);
            let location = info.location_class();
            let (wanted, fixed) = should_scan_volume(
                scope,
                location,
                info.fs_type.as_ref(),
                info.is_os_volume == Some(true),
            );
            let wanted = match scope.volumes {
                VolumeScope::Custom => scope
                    .custom_volumes
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(&root)),
                _ => wanted,
            };
            if !wanted {
                continue;
            }
            let serial = read_meta(&dir).ok().and_then(|m| m.volume_serial);
            if info.supports_usn == Some(true) {
                let Some(serial) = serial else {
                    continue;
                };
                match JournalVolume::of_file(&dir) {
                    Ok(v) => {
                        usn_roots
                            .entry(v.root().to_owned())
                            .or_insert((v, serial, fixed, location, letter));
                    }
                    Err(e) => {
                        tracing::warn!(%root, error = %e, "cannot open the volume for the inventory")
                    }
                }
            } else {
                out.push(Volume {
                    source: Box::new(DirectoryVolumeSource::new(
                        root.clone(),
                        serial,
                        Some(fixed),
                        location,
                    )),
                    identifier: Box::new(
                        PathIdentifier::new(root.clone()).with_policy_cache(policy_cache.clone()),
                    ),
                    watcher: Some(Box::new(WindowsDirectoryWatcher::open(root))),
                    drive_letter: Some(letter),
                    initial_discovery: if location == LocationClass::Removable {
                        Discovery::Removable
                    } else {
                        Discovery::InitialScan
                    },
                });
            }
        }
        out.extend(usn_roots.into_values().map(
            |(v, serial, fixed_volume, location_class, letter)| {
                let v = std::sync::Arc::new(v);
                Volume {
                    source: Box::new(JournalSource {
                        volume: std::sync::Arc::clone(&v),
                        serial,
                        fixed_volume,
                        location_class,
                    }),
                    identifier: Box::new(FileidIdentifier {
                        volume: v,
                        policy_cache: policy_cache.clone(),
                    }),
                    watcher: None,
                    drive_letter: Some(letter),
                    initial_discovery: if location_class == LocationClass::Removable {
                        Discovery::Removable
                    } else {
                        Discovery::InitialScan
                    },
                }
            },
        ));
        // Configured UNC `network_paths` (#60).
        for unc in &scope.network_paths {
            let trimmed = unc.trim();
            if trimmed.is_empty() {
                continue;
            }
            out.push(Volume {
                source: Box::new(DirectoryVolumeSource::new(
                    trimmed.to_owned(),
                    None,
                    Some(false),
                    LocationClass::Network,
                )),
                identifier: Box::new(
                    PathIdentifier::new(trimmed.to_owned()).with_policy_cache(policy_cache.clone()),
                ),
                watcher: Some(Box::new(WindowsDirectoryWatcher::open(trimmed.to_owned()))),
                drive_letter: None,
                initial_discovery: Discovery::InitialScan,
            });
        }
        out
    }
}

impl VolumeProvider for FixedVolumes {
    fn volumes(&self, scope: &InventoryScope) -> Vec<Volume> {
        Self::collect_volumes(scope, None)
    }

    fn volumes_with_policy(
        &self,
        scope: &InventoryScope,
        policy_cache: Option<std::sync::Arc<PolicyCache>>,
    ) -> Vec<Volume> {
        Self::collect_volumes(scope, policy_cache)
    }

    fn volume_for_root(&self, root: &str, _scope: &InventoryScope) -> Option<Volume> {
        let letter = root.chars().next().filter(char::is_ascii_alphabetic);
        Self::open_root(root, letter, Discovery::Removable, None)
    }

    fn volume_for_root_with_policy(
        &self,
        root: &str,
        _scope: &InventoryScope,
        policy_cache: Option<std::sync::Arc<PolicyCache>>,
    ) -> Option<Volume> {
        let letter = root.chars().next().filter(char::is_ascii_alphabetic);
        Self::open_root(root, letter, Discovery::Removable, policy_cache)
    }
}

/// One volume's journal and file table.
struct JournalSource {
    volume: std::sync::Arc<JournalVolume>,
    serial: u64,
    fixed_volume: bool,
    location_class: LocationClass,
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

    fn location_class(&self) -> Option<LocationClass> {
        Some(self.location_class)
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
    policy_cache: Option<std::sync::Arc<PolicyCache>>,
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

    fn enumerate_streams(&mut self, key: EntryKey, _path: &str) -> Vec<StreamSummary> {
        let Ok(file) = self.volume.open_file_by_id(key.file_id) else {
            return Vec::new();
        };
        let Ok(list) = list_streams(&file) else {
            return Vec::new();
        };
        let mut streams = FsStreams::from_list(&list);
        if streams.streams.is_empty() {
            return Vec::new();
        }
        // Bind every stream open to the opened handle's verified final path
        // and 128-bit file ID (T-agent-13), never the caller's cached path.
        let bound = read_meta(&file)
            .ok()
            .and_then(|meta| Some((meta.volume_serial?, meta.file_id?)))
            .filter(|&(serial, id)| {
                serial == key.volume_serial && id == key.file_id && id != [0; 16]
            })
            .and_then(|(serial, id)| {
                let final_path = final_path_of(&file).ok()?.to_win32_string();
                let verbatim = local_verbatim_stream_base(&final_path)?;
                Some((serial, id, verbatim))
            });
        if let Some((volume_serial, file_id, verbatim_base)) = bound {
            let flags = FILE_FLAG_SEQUENTIAL_SCAN
                | FILE_FLAG_OPEN_REPARSE_POINT
                | FILE_FLAG_OPEN_NO_RECALL
                | SECURITY_SQOS_PRESENT
                | SECURITY_ANONYMOUS;
            for info in streams.streams.iter_mut().take(MAX_SNIFFED_STREAMS) {
                if info.name.is_empty() || info.name.contains(['\\', '/', ':', '\0']) {
                    continue;
                }
                let ads_path = format!("{verbatim_base}:{}:$DATA", info.name);
                let Ok(mut ads_file) = OpenOptions::new()
                    .read(true)
                    .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                    .custom_flags(flags)
                    .open(&ads_path)
                else {
                    continue;
                };
                let same = read_meta(&ads_file).is_ok_and(|m| {
                    m.volume_serial == Some(volume_serial) && m.file_id == Some(file_id)
                });
                if !same {
                    continue;
                }
                info.is_executable_content = Some(sniff_stream(&mut ads_file, &info.name));
            }
        }
        streams
            .streams
            .into_iter()
            .map(|s| StreamSummary {
                name: s.name,
                size: s.size,
                executable_content: s.is_executable_content,
            })
            .collect()
    }
}

/// Converts a local file's final path to a verbatim `\\?\` base path suitable
/// for appending `:<stream>:$DATA`, rejecting UNC paths, trailing separators,
/// and paths that already carry a stream suffix.
fn local_verbatim_stream_base(final_path: &str) -> Option<String> {
    if final_path.is_empty() || final_path.ends_with(['\\', '/']) {
        return None;
    }
    let verbatim = if let Some(rest) = final_path.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        let is_drive = bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\';
        let is_volume_guid = rest
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("Volume{"));
        if !is_drive && !is_volume_guid {
            return None;
        }
        final_path.to_owned()
    } else {
        let bytes = final_path.as_bytes();
        if bytes.len() < 3
            || !bytes[0].is_ascii_alphabetic()
            || bytes[1] != b':'
            || bytes[2] != b'\\'
        {
            return None;
        }
        format!(r"\\?\{final_path}")
    };
    let last = verbatim.rsplit('\\').next().unwrap_or("");
    if last.is_empty() || last.contains(':') {
        return None;
    }
    Some(verbatim)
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
        let env = ResolvedIdentityEnv::from_cache(
            self.policy_cache.as_deref(),
            SystemClock.now_utc().unix_secs(),
        );
        let ctx = env.context();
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
