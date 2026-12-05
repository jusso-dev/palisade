//! What the inventory covers (policy `inventory.*`, #60) and the phase-1
//! prefilter: which files are candidates to classify, and in which order.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::OsStr;

use palisade_fileid::filetype::{ExtensionKind, FileKind, classify_bytes};
use palisade_fileid::fsctx::fold_case;
use palisade_fileid::fsctx::volume::{FsType, LocationClass};
pub use palisade_policy::model::{ScanPriority, VolumeScope};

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
    /// Include Hyper-V Cluster Shared Volumes (`\ClusterStorage`, `CSVFS`,
    /// classified as `OtherFixed`) during inventory scans (#68). Disabled by
    /// default so failover cluster shared storage is not disturbed.
    pub scan_cluster_shared_volumes: bool,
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
            scan_cluster_shared_volumes: false,
        }
    }
}

/// Whether `path` lies under a Hyper-V Cluster Shared Volume mount point
/// (`\ClusterStorage` at a volume root, such as `C:\ClusterStorage\Volume1\...`) (#68).
#[must_use]
pub fn is_cluster_shared_volume_path(path: &str) -> bool {
    let folded = fold_case(&path.replace('/', "\\"));
    let prefix = fold_case(r"\ClusterStorage");
    folded
        .match_indices(prefix.as_str())
        .any(|(at, _)| is_root_end(&folded[..at]) && component_ends(&folded, at + prefix.len()))
}

/// Whether a Windows volume filesystem type denotes a Cluster Shared Volume
/// (`CSVFS`) (#68).
#[must_use]
pub fn is_cluster_shared_volume_fs(fs_type: Option<&FsType>) -> bool {
    matches!(fs_type, Some(FsType::Other(name)) if name.eq_ignore_ascii_case("CSVFS"))
}

/// Classifies `path` for inventory location reporting: Cluster Shared Volume
/// paths are always treated as [`LocationClass::OtherFixed`] even when mounted
/// under the OS volume's `C:\ClusterStorage` directory (#68).
#[must_use]
pub fn location_class_for_path(path: &str, base: LocationClass) -> LocationClass {
    if is_cluster_shared_volume_path(path) {
        LocationClass::OtherFixed
    } else {
        base
    }
}

/// Whether a volume with `location` and `fs_type` should be included for
/// `scope` (#60, #68). Cluster Shared Volumes (`CSVFS`) are treated as
/// [`LocationClass::OtherFixed`] and scanned only when
/// [`InventoryScope::scan_cluster_shared_volumes`] is enabled.
#[must_use]
pub fn should_scan_volume(
    scope: &InventoryScope,
    location: LocationClass,
    fs_type: Option<&FsType>,
    is_os_volume: bool,
) -> (bool, bool) {
    let is_csv = is_cluster_shared_volume_fs(fs_type);
    if is_csv {
        let wanted = scope.scan_cluster_shared_volumes
            && matches!(
                scope.volumes,
                VolumeScope::AllFixed | VolumeScope::AllFixedAndRemovable
            );
        return (wanted, true);
    }
    let fixed = matches!(
        location,
        LocationClass::OsVolume | LocationClass::OtherFixed
    );
    let wanted = match scope.volumes {
        VolumeScope::OsOnly => is_os_volume,
        VolumeScope::AllFixed => fixed,
        VolumeScope::AllFixedAndRemovable => fixed || location == LocationClass::Removable,
        VolumeScope::Custom => false,
    };
    (wanted, fixed)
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
    /// Applies policy-delivered `settings.inventory.*` overrides on top of
    /// `base` (preserving built-in OS exclusions plus any governor exclusions) (#60).
    pub fn apply_policy(
        &mut self,
        base: &Self,
        policy: Option<&palisade_policy::model::InventorySettings>,
        extra_excludes: &[String],
    ) {
        self.volumes = policy.map_or(base.volumes, |p| p.volumes);
        self.custom_volumes = policy.map_or_else(
            || base.custom_volumes.clone(),
            |p| {
                if p.custom_volumes.is_empty() {
                    base.custom_volumes.clone()
                } else {
                    p.custom_volumes.clone()
                }
            },
        );
        self.network_paths = policy.map_or_else(
            || base.network_paths.clone(),
            |p| {
                if p.network_paths.is_empty() {
                    base.network_paths.clone()
                } else {
                    p.network_paths.clone()
                }
            },
        );
        self.include_archives = policy.map_or(base.include_archives, |p| p.include_archives);
        self.skip_os_vendor_signed_in_windir = policy
            .map_or(base.skip_os_vendor_signed_in_windir, |p| {
                p.skip_os_vendor_signed_in_windir
            });
        self.max_file_size_for_hash = policy
            .and_then(|p| p.max_file_size_for_hash)
            .unwrap_or(base.max_file_size_for_hash);
        self.ads_scan = policy.and_then(|p| p.ads_scan).unwrap_or(base.ads_scan);
        self.sniff_unknown_extensions = policy
            .and_then(|p| p.sniff_unknown_extensions)
            .unwrap_or(base.sniff_unknown_extensions);
        self.scan_priority = policy.map_or(base.scan_priority, |p| p.scan_priority);
        self.scan_cluster_shared_volumes = policy.map_or(base.scan_cluster_shared_volumes, |p| {
            p.scan_cluster_shared_volumes
        });
        let mut excludes = base.exclude_paths.clone();
        if let Some(p) = policy {
            excludes.extend(p.exclude_paths.iter().cloned());
        }
        excludes.extend(extra_excludes.iter().cloned());
        self.exclude_paths = excludes;
    }

    /// Whether `path` (a Win32 path, with its volume root) is left out.
    #[must_use]
    pub fn excludes(&self, path: &str) -> bool {
        if !self.scan_cluster_shared_volumes && is_cluster_shared_volume_path(path) {
            return true;
        }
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

    #[test]
    fn cluster_shared_volumes_are_other_fixed_and_excluded_by_default() {
        let default = InventoryScope::default();
        assert!(!default.scan_cluster_shared_volumes);
        for csv in [
            r"C:\ClusterStorage\Volume1\VMs\disk.vhdx",
            r"c:\clusterstorage\volume2\app.exe",
            r"\\?\Volume{abc}\ClusterStorage\Volume1\tool.exe",
        ] {
            assert!(is_cluster_shared_volume_path(csv), "{csv}");
            assert!(default.excludes(csv), "{csv}");
            assert_eq!(
                location_class_for_path(csv, LocationClass::OsVolume),
                LocationClass::OtherFixed
            );
        }
        assert!(!is_cluster_shared_volume_path(
            r"C:\Data\ClusterStorage\app.exe"
        ));
        assert!(!is_cluster_shared_volume_path(
            r"C:\ClusterStorage2\app.exe"
        ));
        assert_eq!(
            location_class_for_path(r"C:\Windows\System32\cmd.exe", LocationClass::OsVolume),
            LocationClass::OsVolume
        );

        let opted_in = InventoryScope {
            scan_cluster_shared_volumes: true,
            ..InventoryScope::default()
        };
        assert!(!opted_in.excludes(r"C:\ClusterStorage\Volume1\app.exe"));

        let csv_fs = FsType::from_name("CSVFS");
        assert!(is_cluster_shared_volume_fs(Some(&csv_fs)));
        assert!(!is_cluster_shared_volume_fs(Some(&FsType::Ntfs)));
        assert_eq!(
            should_scan_volume(&default, LocationClass::Unknown, Some(&csv_fs), false),
            (false, true)
        );
        assert_eq!(
            should_scan_volume(&opted_in, LocationClass::Unknown, Some(&csv_fs), false),
            (true, true)
        );
    }

    #[test]
    fn apply_policy_updates_inventory_knobs_and_preserves_builtin_excludes() {
        let base = InventoryScope::default();
        let mut scope = base.clone();
        let policy = palisade_policy::model::InventorySettings {
            scan_priority: ScanPriority::High,
            scan_cluster_shared_volumes: true,
            volumes: VolumeScope::AllFixedAndRemovable,
            custom_volumes: vec![r"E:\".into()],
            network_paths: vec![r"\\files\share".into()],
            include_archives: true,
            exclude_paths: vec![r"\Scratch".into()],
            skip_os_vendor_signed_in_windir: true,
            max_file_size_for_hash: Some(128 << 20),
            ads_scan: Some(false),
            sniff_unknown_extensions: Some(false),
        };
        scope.apply_policy(&base, Some(&policy), &[r"C:\PerfSkip".into()]);
        assert_eq!(scope.scan_priority, ScanPriority::High);
        assert!(scope.scan_cluster_shared_volumes);
        assert_eq!(scope.volumes, VolumeScope::AllFixedAndRemovable);
        assert_eq!(scope.custom_volumes, vec![r"E:\".to_owned()]);
        assert_eq!(scope.network_paths, vec![r"\\files\share".to_owned()]);
        assert!(scope.include_archives);
        assert!(scope.skip_os_vendor_signed_in_windir);
        assert_eq!(scope.max_file_size_for_hash, 128 << 20);
        assert!(!scope.ads_scan);
        assert!(!scope.sniff_unknown_extensions);
        // Built-in OS exclusions plus policy and governor exclusions all apply.
        assert!(scope.excludes(r"C:\System Volume Information\data.exe"));
        assert!(scope.excludes(r"C:\Scratch\tool.exe"));
        assert!(scope.excludes(r"C:\PerfSkip\tmp.exe"));
    }
}
