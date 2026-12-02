//! What the inventory covers (policy `inventory.*`, #60) and the phase-1
//! prefilter: which files are candidates to classify, and in which order.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::OsStr;

use palisade_fileid::filetype::{ExtensionKind, FileKind, classify_bytes};
use palisade_fileid::fsctx::fold_case;

use super::entry::IdentitySummary;
use crate::profile::os_ids::OS_VENDOR_PUBLISHERS;

/// Folder size threshold above which PE files are prioritised before all other
/// files in that folder during inventory scans (#60).
pub const PE_FIRST_FOLDER_THRESHOLD: usize = 1_000;

/// Default days before an inactive non-present entry ages out of the uploaded
/// active set (#60).
pub const DEFAULT_AGE_OUT_DAYS: u32 = 90;

/// Default days between Merkle full-reconciliation checks (#60).
pub const DEFAULT_FULL_SYNC_DAYS: u32 = 7;

/// Default days between scheduled consistency checks (#60).
pub const DEFAULT_CONSISTENCY_CHECK_DAYS: u32 = 7;

/// Which volumes the inventory scans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VolumeScope {
    /// The volume holding the Windows directory only.
    OsOnly,
    /// Every fixed volume.
    #[default]
    AllFixed,
    /// Every fixed and removable volume.
    AllFixedAndRemovable,
    /// The volumes listed in [`InventoryScope::custom_volumes`].
    Custom,
}

/// How hard the scan may use the machine. The budgets themselves are #65.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScanPriority {
    /// Background I/O priority and an idle-time preference.
    #[default]
    Low,
    /// Normal priority.
    Normal,
    /// As fast as the budgets allow.
    High,
}

/// The inventory's scope settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryScope {
    /// Which volumes to scan.
    pub volumes: VolumeScope,
    /// Volume GUID paths for [`VolumeScope::Custom`].
    pub custom_volumes: Vec<String>,
    /// UNC paths to include. Off (empty) by default.
    pub network_paths: Vec<String>,
    /// Count archives (ZIP, CAB and the like) as candidates too.
    pub include_archives: bool,
    /// Path prefixes to leave out, matched case-insensitively on whole
    /// components.
    pub exclude_paths: Vec<String>,
    /// File names to leave out anywhere (`pagefile.sys` and the like).
    pub exclude_names: Vec<String>,
    /// Classify files whose extension says nothing about their content by
    /// reading them, in user-writable locations.
    pub sniff_unknown_extensions: bool,
    /// Count OS-vendor-signed files under the Windows directory, without
    /// uploading them one by one.
    pub skip_os_vendor_signed_in_windir: bool,
    /// Files larger than this are classified but not hashed.
    pub max_file_size_for_hash: u64,
    /// Scan alternate data streams on NTFS.
    pub ads_scan: bool,
    /// Scan priority.
    pub scan_priority: ScanPriority,
    /// Days a deleted entry is kept before it is purged.
    pub deleted_retention_days: u32,
    /// Days an inactive non-present entry is kept in the active set before
    /// ageing out (#60).
    pub age_out_days: u32,
    /// Days between Merkle-style full reconciliation checks (#60).
    pub full_sync_days: u32,
    /// Days between scheduled consistency checks (#60).
    pub consistency_check_interval_days: u32,
    /// Whether newly arrived removable volumes are scanned on arrival (#60).
    pub removable_scan_on_arrival: bool,
    /// Catalog directories whose `.cat` changes are forwarded to the catalog
    /// index (#51, #60).
    pub catalog_dirs: Vec<String>,
}

impl Default for InventoryScope {
    fn default() -> Self {
        Self {
            volumes: VolumeScope::default(),
            custom_volumes: Vec::new(),
            network_paths: Vec::new(),
            include_archives: false,
            exclude_paths: vec![
                r"\System Volume Information".into(),
                r"\$Recycle.Bin".into(),
            ],
            exclude_names: vec![
                "pagefile.sys".into(),
                "hiberfil.sys".into(),
                "swapfile.sys".into(),
            ],
            sniff_unknown_extensions: true,
            skip_os_vendor_signed_in_windir: false,
            max_file_size_for_hash: 4 << 30,
            ads_scan: true,
            scan_priority: ScanPriority::default(),
            deleted_retention_days: 14,
            age_out_days: DEFAULT_AGE_OUT_DAYS,
            full_sync_days: DEFAULT_FULL_SYNC_DAYS,
            consistency_check_interval_days: DEFAULT_CONSISTENCY_CHECK_DAYS,
            removable_scan_on_arrival: false,
            catalog_dirs: vec![
                r"\Windows\System32\CatRoot".into(),
                r"\Windows\System32\CatRoot2".into(),
            ],
        }
    }
}

/// What the name alone says about a file, before its content is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Candidate {
    /// A PE image by its extension: scanned first.
    Pe,
    /// A script by its extension.
    Script,
    /// An installer or app package by its extension.
    Installer,
    /// Another executable-content extension.
    OtherExecutable,
    /// An archive, when archives are included.
    Archive,
    /// No extension, or one the classifier does not know: its content
    /// must be read to tell.
    Unknown,
}

impl InventoryScope {
    /// Whether `path` (a Win32 path, with its volume root) is left out.
    #[must_use]
    pub fn excludes(&self, path: &str) -> bool {
        let folded = fold_case(path);
        let name = folded.rsplit(['\\', '/']).next().unwrap_or_default();
        if self.exclude_names.iter().any(|n| fold_case(n) == name) {
            return true;
        }
        self.exclude_paths.iter().any(|prefix| {
            let p = fold_case(prefix.trim_end_matches('\\'));
            if p.starts_with('\\') && !p.starts_with(r"\\") {
                // Rooted at any volume: match after the root.
                folded.match_indices(p.as_str()).any(|(at, _)| {
                    is_root_end(&folded[..at]) && component_ends(&folded, at + p.len())
                })
            } else {
                folded.starts_with(p.as_str()) && component_ends(&folded, p.len())
            }
        })
    }

    /// What the name says, or `None` if the file is not a candidate at
    /// all: its extension says it is a document, image or other content
    /// that never runs code. `user_writable` decides whether a file with
    /// an unknown extension is sniffed ([`Self::sniff_unknown_extensions`]
    /// applies to user-writable locations; elsewhere it is not).
    #[must_use]
    pub fn candidate(&self, name: &str, user_writable: bool) -> Option<Candidate> {
        // The classifier's extension table, with no content.
        let c = classify_bytes(&[], Some(OsStr::new(name)));
        match c.extension_kind {
            ExtensionKind::Kind(kind) => self.by_kind(kind),
            ExtensionKind::Inert => None,
            ExtensionKind::None | ExtensionKind::Other => {
                (self.sniff_unknown_extensions && user_writable).then_some(Candidate::Unknown)
            }
            _ => Some(Candidate::Unknown),
        }
    }

    fn by_kind(&self, kind: FileKind) -> Option<Candidate> {
        match kind {
            FileKind::Pe => Some(Candidate::Pe),
            FileKind::Script(_) => Some(Candidate::Script),
            FileKind::Msi
            | FileKind::Msp
            | FileKind::Mst
            | FileKind::Msm
            | FileKind::Msix
            | FileKind::Appx
            | FileKind::MsixBundle
            | FileKind::AppxBundle => Some(Candidate::Installer),
            k if k.is_executable_content() => Some(Candidate::OtherExecutable),
            FileKind::Zip | FileKind::Cab | FileKind::SevenZip | FileKind::Rar
                if self.include_archives =>
            {
                Some(Candidate::Archive)
            }
            _ => None,
        }
    }

    /// Whether `path` sits under `\Windows` (including `\Windows\WinSxS`) and
    /// `summary` carries a trusted OS-vendor signature, eligible for count-only
    /// suppression when [`Self::skip_os_vendor_signed_in_windir`] is enabled (#60).
    #[must_use]
    pub fn is_os_vendor_signed_in_windir(&self, path: &str, summary: &IdentitySummary) -> bool {
        if !self.skip_os_vendor_signed_in_windir {
            return false;
        }
        if !is_in_windir(path) {
            return false;
        }
        if summary.signing_state.as_deref() != Some("trusted") {
            return false;
        }
        let Some(signer) = summary.signer.as_deref() else {
            return false;
        };
        let signer_folded = fold_case(signer.trim());
        OS_VENDOR_PUBLISHERS
            .iter()
            .any(|p| fold_case(p) == signer_folded)
    }

    /// Whether `path` names a `.cat` catalog file inside one of
    /// [`Self::catalog_dirs`] (#51, #60).
    #[must_use]
    pub fn is_catalog_path(&self, path: &str) -> bool {
        if !path.rsplit(['\\', '/']).next().is_some_and(|name| {
            name.len() > 4 && name[name.len() - 4..].eq_ignore_ascii_case(".cat")
        }) {
            return false;
        }
        let folded = fold_case(path);
        self.catalog_dirs
            .iter()
            .any(|dir| matches_prefix(&folded, dir))
    }

    /// Orders a batch of scan items so PE files come first, followed by scripts,
    /// installers, other executables, archives, unknown extensions, and inert
    /// entries. In any folder containing more than [`PE_FIRST_FOLDER_THRESHOLD`]
    /// files, PE files in that folder are guaranteed to precede all non-PE files
    /// in that folder (#60).
    #[must_use]
    pub fn order_batch<T>(&self, items: Vec<T>, path_of: impl Fn(&T) -> Option<&str>) -> Vec<T> {
        if items.len() <= 1 {
            return items;
        }
        let mut folder_counts: BTreeMap<String, usize> = BTreeMap::new();
        for item in &items {
            if let Some(p) = path_of(item) {
                let folder = parent_folder_folded(p);
                *folder_counts.entry(folder).or_insert(0) += 1;
            }
        }
        let mut indexed: Vec<(usize, u8, u8, T)> = items
            .into_iter()
            .enumerate()
            .map(|(idx, item)| {
                let (folder_rank, cand_rank) = match path_of(&item) {
                    Some(p) => {
                        let folder = parent_folder_folded(p);
                        let large_folder = folder_counts
                            .get(&folder)
                            .is_some_and(|&n| n > PE_FIRST_FOLDER_THRESHOLD);
                        let name = p.rsplit(['\\', '/']).next().unwrap_or(p);
                        let cand = self.candidate(name, true);
                        let c_rank = match cand {
                            Some(Candidate::Pe) => 0,
                            Some(Candidate::Script) => 1,
                            Some(Candidate::Installer) => 2,
                            Some(Candidate::OtherExecutable) => 3,
                            Some(Candidate::Archive) => 4,
                            Some(Candidate::Unknown) => 5,
                            None => 6,
                        };
                        // In folders exceeding PE_FIRST_FOLDER_THRESHOLD, push PE
                        // files to tier 0 and non-PE files to tier 1.
                        let f_rank = if large_folder {
                            u8::from(cand != Some(Candidate::Pe))
                        } else {
                            0
                        };
                        (f_rank, c_rank)
                    }
                    None => (1, 7),
                };
                (idx, folder_rank, cand_rank, item)
            })
            .collect();
        indexed.sort_by_key(|(idx, f_rank, c_rank, _)| (*c_rank, *f_rank, *idx));
        indexed.into_iter().map(|(_, _, _, item)| item).collect()
    }
}

/// Parent directory of `path`, case-folded without trailing separator.
fn parent_folder_folded(path: &str) -> String {
    let folded = fold_case(path);
    match folded.rfind(['\\', '/']) {
        Some(pos) => folded[..pos].to_owned(),
        None => String::new(),
    }
}

/// Whether `folded_path` matches a volume-rooted (`\Dir`) or absolute (`C:\Dir`)
/// directory prefix on a whole component boundary.
fn matches_prefix(folded_path: &str, prefix: &str) -> bool {
    let p = fold_case(prefix.trim_end_matches(['\\', '/']));
    if p.starts_with('\\') && !p.starts_with(r"\\") {
        folded_path.match_indices(p.as_str()).any(|(at, _)| {
            is_root_end(&folded_path[..at]) && component_ends(folded_path, at + p.len())
        })
    } else {
        folded_path.starts_with(p.as_str()) && component_ends(folded_path, p.len())
    }
}

/// Whether `path` resides under `\Windows` (including `\Windows\WinSxS`) on any
/// drive or volume GUID root.
fn is_in_windir(path: &str) -> bool {
    let folded = fold_case(path);
    matches_prefix(&folded, r"\Windows")
}

/// Whether `before` is a whole volume root (`c:` or a `\\?\…` prefix up
/// to its root), so a rooted exclusion matches only at the volume's top.
fn is_root_end(before: &str) -> bool {
    let b = before.trim_start_matches(r"\\?\");
    let volume = b
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("volume{"));
    (b.len() == 2 && b.ends_with(':')) || (volume && b.ends_with('}') && !b.contains('\\'))
}

/// Whether `text` ends at `at` or has a separator there.
fn component_ends(text: &str, at: usize) -> bool {
    matches!(text.as_bytes().get(at), None | Some(b'\\' | b'/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_exclusions() {
        let s = InventoryScope::default();
        for p in [
            r"C:\pagefile.sys",
            r"D:\HIBERFIL.SYS",
            r"C:\System Volume Information\x.exe",
            r"C:\$Recycle.Bin\S-1-5-21\a.exe",
            r"\\?\Volume{abc}\$Recycle.Bin\a.exe",
        ] {
            assert!(s.excludes(p), "{p}");
        }
        for p in [
            r"C:\Windows\System32\cmd.exe",
            r"C:\data\System Volume Information\x.exe",
            r"C:\$Recycle.Bin2\a.exe",
            r"C:\x\pagefile.sys.exe",
        ] {
            assert!(!s.excludes(p), "{p}");
        }
    }

    #[test]
    fn absolute_exclusions_match_whole_components() {
        let s = InventoryScope {
            exclude_paths: vec![r"C:\ProgramData\Palisade\".into()],
            ..InventoryScope::default()
        };
        assert!(s.excludes(r"c:\programdata\palisade"));
        assert!(s.excludes(r"C:\ProgramData\Palisade\store\x.exe"));
        assert!(!s.excludes(r"C:\ProgramData\PalisadeX\x.exe"));
    }

    #[test]
    fn candidates_by_name() {
        let s = InventoryScope::default();
        assert_eq!(s.candidate("a.EXE", false), Some(Candidate::Pe));
        assert_eq!(s.candidate("a.dll", false), Some(Candidate::Pe));
        assert_eq!(s.candidate("a.ps1", false), Some(Candidate::Script));
        assert_eq!(s.candidate("a.msi", false), Some(Candidate::Installer));
        assert_eq!(
            s.candidate("a.lnk", false),
            Some(Candidate::OtherExecutable)
        );
        assert_eq!(s.candidate("a.pdf", true), None, "inert");
        assert_eq!(s.candidate("a.zip", false), None, "archives off");
        // Unknown extensions are sniffed only where users can write.
        assert_eq!(s.candidate("a.xyz", true), Some(Candidate::Unknown));
        assert_eq!(s.candidate("noext", true), Some(Candidate::Unknown));
        assert_eq!(s.candidate("a.xyz", false), None);
        let s = InventoryScope {
            include_archives: true,
            sniff_unknown_extensions: false,
            ..InventoryScope::default()
        };
        assert_eq!(s.candidate("a.zip", false), Some(Candidate::Archive));
        assert_eq!(s.candidate("a.xyz", true), None);
        // PE first, then scripts, installers and the rest.
        assert!(Candidate::Pe < Candidate::Script);
        assert!(Candidate::Script < Candidate::Installer);
        assert!(Candidate::Installer < Candidate::OtherExecutable);
    }
}
