//! File-system context (#54): path normalisation, ACLs, volume/bus, MotW, NTFS, DFS, reparse, streams.

#![forbid(unsafe_code)]

pub mod acl;
pub mod dfs;
pub mod meta;
pub mod motw;
pub mod ntfs;
pub mod origin_ea;
pub mod path;
pub mod reparse;
pub mod sid;
pub mod streams;
pub mod upcase;
pub mod vars;
pub mod volume;
pub mod writable;

pub use acl::{
    Ace, AceKind, AdminSids, Ancestor, DescriptorError, EvaluationOptions, ObjectKind,
    ObjectWritability, OsCheck, OwnerInfo, OwnerTrustClass, Principal, PrincipalRights,
    SecurityDescriptor, Writability, WriteRights, assess_path, evaluate, sanitized_self_relative,
};
pub use motw::{Motw, MotwWarning, Zone, parse_zone_identifier};
pub use origin_ea::{
    HostUrlSource, MAX_ORIGIN_EA_BYTES, NATIVE_ORIGIN_CLAIM_EA_NAME, NativeOriginClaim,
    NativeOriginFlags, NativeOriginSource, OriginEaError, OriginMacKey, OriginPersistence,
    OriginRecord, OriginSourceKind, OriginWriter, PALISADE_ORIGIN_EA_NAME,
    PALISADE_PURGE_ORIGIN_EA_NAME, RawEaEntry, decode_and_verify_origin_ea, encode_origin_ea,
    parse_full_ea_information, parse_native_origin_claim, redact_url_query,
    verify_origin_for_content,
};
pub use path::{
    CaseSensitivityResolver, NormalizedPath, PathError, PathNotes, Prefix, Root, ShortNameResolver,
    Stream, fold_case, normalize_nt, normalize_win32,
};
pub use sid::{Sid, SidError};
pub use upcase::{
    DataRun, ReadUpcaseError, STANDARD_UPCASE_CRC, UpcaseDataLocation, UpcaseError, UpcaseTable,
    VolumeClusterReader, VolumeTableResult, VolumeUpcase, fold_with_table, load_volume_upcase,
    parse_data_runs, parse_upcase_data, parse_upcase_info, read_upcase_table,
};
pub use vars::{KnownFolders, PathVariable, path_variables_matched};
pub use volume::{
    BusType, DriveType, FsType, HotplugInfo, LocationClass, NetworkEvidence, StorageDevice,
    VolumeInfo, combined_hotplug, nt_path_on_network, opened_name_on_network, parse_hotplug_info,
    parse_storage_device_descriptor,
};

/// All known path forms for one file (`original` is always present; others require OS lookups).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathForms {
    /// Path as originally supplied.
    pub original: String,
    /// Normalised form of `original`.
    pub normalized: Result<NormalizedPath, PathError>,
    /// NT device form (`\Device\HarddiskVolumeN\...`).
    pub nt_path: Option<NormalizedPath>,
    /// Drive-letter form (`C:\...`).
    pub dos_path: Option<NormalizedPath>,
    /// Volume GUID form (`\\?\Volume{GUID}\...`).
    pub volume_guid_path: Option<NormalizedPath>,
    /// Form with all 8.3 short names expanded.
    pub long_path: Option<NormalizedPath>,
    /// UNC form for network paths or mapped drives.
    pub unc_path: Option<NormalizedPath>,
    /// Resolved DFS target path.
    pub dfs_target: Option<NormalizedPath>,
    /// Outcome of DFS namespace lookup, if attempted.
    pub dfs: Option<dfs::DfsOutcome>,
    /// Final resolved path of the opened handle (preferred for policy decisions).
    pub final_path: Option<NormalizedPath>,
}

impl PathForms {
    /// Builds all offline-derivable forms from a Win32 path string.
    #[must_use]
    pub fn from_original(original: &str) -> Self {
        Self::from_normalized(original, normalize_win32(original))
    }

    fn from_normalized(original: &str, normalized: Result<NormalizedPath, PathError>) -> Self {
        let mut forms = Self {
            original: original.to_owned(),
            normalized: normalized.clone(),
            nt_path: None,
            dos_path: None,
            volume_guid_path: None,
            long_path: None,
            unc_path: None,
            dfs_target: None,
            dfs: None,
            final_path: None,
        };
        if let Ok(p) = normalized
            && p.short_name_candidates().is_empty()
        {
            match p.root() {
                Root::Drive(_) => forms.dos_path = Some(p.clone()),
                Root::Unc { .. } => forms.unc_path = Some(p.clone()),
                Root::NtDevice(_) => forms.nt_path = Some(p.clone()),
                Root::VolumeGuid(_) => forms.volume_guid_path = Some(p.clone()),
                Root::DosDevice(_) => {}
            }
            forms.long_path = Some(p);
        }
        forms
    }

    /// Builds offline-derivable forms from an NT object path (`\Device\HarddiskVolumeN\...`).
    #[must_use]
    pub fn from_nt(original: &str) -> Self {
        Self::from_normalized(original, normalize_nt(original))
    }

    /// Link-resolved handle path used for policy matching (no fallback to unverified lexical names).
    #[must_use]
    pub fn canonical(&self) -> Option<&NormalizedPath> {
        self.final_path.as_ref()
    }

    /// Case-folded match key of [`Self::canonical`].
    #[must_use]
    pub fn case_folded(&self) -> Option<String> {
        self.canonical().and_then(|p| p.match_key().ok())
    }

    /// Long lexical path (short names expanded, links not resolved).
    #[must_use]
    pub fn lexical(&self) -> Option<&NormalizedPath> {
        self.long_path.as_ref()
    }

    /// Folded network key (DFS target or UNC form); `None` if local, short-named, or DFS-unresolved.
    #[must_use]
    pub fn network_key(&self) -> Option<String> {
        if self.dfs_unresolved() {
            return None;
        }
        self.dfs_target
            .as_ref()
            .or(self.unc_path.as_ref())
            .and_then(|p| p.match_key().ok())
    }

    /// Returns whether a DFS lookup timed out or failed.
    #[must_use]
    pub fn dfs_unresolved(&self) -> bool {
        matches!(
            self.dfs,
            Some(dfs::DfsOutcome::TimedOut | dfs::DfsOutcome::Failed(_))
        )
    }

    /// Case-folded match key of [`Self::lexical`].
    #[must_use]
    pub fn lexical_key(&self) -> Option<String> {
        self.lexical().and_then(|p| p.match_key().ok())
    }
}

/// Collected file-system context attributes for a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsContext {
    /// Path forms.
    pub path: PathForms,
    /// Volume classification and storage metadata.
    pub volume: Option<VolumeInfo>,
    /// File owner classification.
    pub owner: Option<OwnerInfo>,
    /// Non-administrator writability assessment.
    pub writability: Option<Writability>,
    /// Mark-of-the-Web (`None` = unread, `Some(None)` = no stream).
    pub motw: Option<Option<Motw>>,
    /// Matched Palisade path variables.
    pub path_variables_matched: Option<Vec<PathVariable>>,
    /// File ID, USN, timestamps, and attributes.
    pub meta: Option<meta::FileMeta>,
    /// Hard link metadata.
    pub hard_links: Option<meta::HardLinks>,
    /// Alternate data streams.
    pub streams: Option<streams::FsStreams>,
    /// Reparse point on the final path component (`None` = unread, `Some(None)` = not a reparse point).
    pub reparse: Option<Option<reparse::ReparsePoint>>,
}

impl FsContext {
    /// Creates a context containing only offline-derivable path forms.
    #[must_use]
    pub fn from_path(original: &str) -> Self {
        Self {
            path: PathForms::from_original(original),
            volume: None,
            owner: None,
            writability: None,
            motw: None,
            path_variables_matched: None,
            meta: None,
            hard_links: None,
            streams: None,
            reparse: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_forms_dfs_and_canonical_keys() {
        let f = PathForms::from_original(r"c:\windows\system32\cmd.exe.");
        assert_eq!(
            f.dos_path
                .as_ref()
                .map(NormalizedPath::to_win32_string)
                .as_deref(),
            Some(r"C:\windows\system32\cmd.exe")
        );
        assert_eq!(
            f.lexical_key().as_deref(),
            Some(r"C:\WINDOWS\SYSTEM32\CMD.EXE")
        );
        assert_eq!((f.canonical(), f.case_folded()), (None, None));

        let s = PathForms::from_original(r"C:\PROGRA~1\x.exe");
        assert!(
            s.normalized.is_ok()
                && s.long_path.is_none()
                && s.lexical_key().is_none()
                && s.case_folded().is_none()
        );
        let u = PathForms::from_original(r"\\srv\share\x.exe");
        assert!(u.unc_path.is_some() && u.dos_path.is_none());
        let bad = PathForms::from_original(r"relative\x.exe");
        assert_eq!(bad.normalized, Err(PathError::NotFullyQualified));
        assert!(bad.canonical().is_none() && bad.lexical().is_none());
        let nt = PathForms::from_nt(r"\Device\HarddiskVolume3\Windows\x.exe");
        assert!(nt.nt_path.is_some() && nt.lexical().is_some() && nt.canonical().is_none());
        let ctx = FsContext::from_path(r"C:\x.exe");
        assert!(
            ctx.motw.is_none()
                && ctx.meta.is_none()
                && ctx.hard_links.is_none()
                && ctx.streams.is_none()
                && ctx.reparse.is_none()
                && ctx.path.lexical().is_some()
                && ctx.path.canonical().is_none()
        );

        let mut f = PathForms::from_original(r"\\corp\dfs\apps\tool.exe");
        let key = f.network_key();
        assert_eq!(key.as_deref(), Some(r"\\CORP\DFS\APPS\TOOL.EXE"));
        f.dfs = Some(dfs::DfsOutcome::NotDfs);
        assert_eq!(f.network_key(), key);
        assert!(!f.dfs_unresolved());
        for outcome in [
            dfs::DfsOutcome::TimedOut,
            dfs::DfsOutcome::Failed("unreachable".into()),
        ] {
            f.dfs = Some(outcome);
            assert!(f.dfs_unresolved() && f.network_key().is_none() && f.lexical_key().is_some());
        }
        let target = normalize_win32(r"\\srv\apps\tool.exe").unwrap();
        f.dfs = Some(dfs::DfsOutcome::Resolved(target.clone()));
        f.dfs_target = Some(target);
        assert_eq!(f.network_key().as_deref(), Some(r"\\SRV\APPS\TOOL.EXE"));

        let mut f = PathForms::from_original(r"C:\trusted\link.exe");
        assert_eq!(f.case_folded(), None);
        f.final_path = normalize_win32(r"C:\untrusted\payload.exe").ok();
        assert_eq!(
            f.case_folded().as_deref(),
            Some(r"C:\UNTRUSTED\PAYLOAD.EXE")
        );
        assert_eq!(f.lexical_key().as_deref(), Some(r"C:\TRUSTED\LINK.EXE"));
        f.final_path = normalize_win32(r"C:\PROGRA~1\x.exe").ok();
        assert_eq!(f.case_folded(), None);
        let mut odd = normalize_win32(r"D:\x.exe").unwrap();
        odd.mark_fold_unknown();
        f.final_path = Some(odd);
        assert_eq!(f.case_folded(), None);
    }
}
