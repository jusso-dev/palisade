//! File IDs, timestamps, Windows attributes, and hard links (#54).

#![forbid(unsafe_code)]

use crate::hash::FileTime;

/// Raw Windows `FILE_ATTRIBUTE_*` bitmask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct FileAttributes(pub u32);

impl FileAttributes {
    /// `FILE_ATTRIBUTE_READONLY`.
    pub const READONLY: u32 = 0x0000_0001;
    /// `FILE_ATTRIBUTE_HIDDEN`.
    pub const HIDDEN: u32 = 0x0000_0002;
    /// `FILE_ATTRIBUTE_SYSTEM`.
    pub const SYSTEM: u32 = 0x0000_0004;
    /// `FILE_ATTRIBUTE_DIRECTORY`.
    pub const DIRECTORY: u32 = 0x0000_0010;
    /// `FILE_ATTRIBUTE_SPARSE_FILE`.
    pub const SPARSE: u32 = 0x0000_0200;
    /// `FILE_ATTRIBUTE_REPARSE_POINT`.
    pub const REPARSE_POINT: u32 = 0x0000_0400;
    /// `FILE_ATTRIBUTE_COMPRESSED`.
    pub const COMPRESSED: u32 = 0x0000_0800;
    /// `FILE_ATTRIBUTE_OFFLINE`.
    pub const OFFLINE: u32 = crate::hash::FILE_ATTRIBUTE_OFFLINE;
    /// `FILE_ATTRIBUTE_ENCRYPTED`.
    pub const ENCRYPTED: u32 = 0x0000_4000;
    /// `FILE_ATTRIBUTE_RECALL_ON_OPEN`.
    pub const RECALL_ON_OPEN: u32 = crate::hash::FILE_ATTRIBUTE_RECALL_ON_OPEN;
    /// `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`.
    pub const RECALL_ON_DATA_ACCESS: u32 = crate::hash::FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;

    const fn has(self, bit: u32) -> bool {
        self.0 & bit != 0
    }

    /// Read-only.
    #[must_use]
    pub const fn readonly(self) -> bool {
        self.has(Self::READONLY)
    }
    /// Hidden.
    #[must_use]
    pub const fn hidden(self) -> bool {
        self.has(Self::HIDDEN)
    }
    /// System.
    #[must_use]
    pub const fn system(self) -> bool {
        self.has(Self::SYSTEM)
    }
    /// Directory.
    #[must_use]
    pub const fn directory(self) -> bool {
        self.has(Self::DIRECTORY)
    }
    /// Sparse file.
    #[must_use]
    pub const fn sparse(self) -> bool {
        self.has(Self::SPARSE)
    }
    /// Reparse point.
    #[must_use]
    pub const fn reparse_point(self) -> bool {
        self.has(Self::REPARSE_POINT)
    }
    /// File-system compressed.
    #[must_use]
    pub const fn compressed(self) -> bool {
        self.has(Self::COMPRESSED)
    }
    /// Offline (data not stored locally).
    #[must_use]
    pub const fn offline(self) -> bool {
        self.has(Self::OFFLINE)
    }
    /// File-system encrypted.
    #[must_use]
    pub const fn encrypted(self) -> bool {
        self.has(Self::ENCRYPTED)
    }
    /// Recalled from cloud on open.
    #[must_use]
    pub const fn recall_on_open(self) -> bool {
        self.has(Self::RECALL_ON_OPEN)
    }
    /// Recalled from cloud on data read.
    #[must_use]
    pub const fn recall_on_data_access(self) -> bool {
        self.has(Self::RECALL_ON_DATA_ACCESS)
    }
    /// Cloud placeholder (offline or recalled on open/data access).
    #[must_use]
    pub const fn is_placeholder(self) -> bool {
        self.offline() || self.recall_on_open() || self.recall_on_data_access()
    }
}

/// File identifiers, timestamps, and attributes read from one handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileMeta {
    /// 64-bit volume serial number (`FILE_ID_INFO`).
    pub volume_serial: Option<u64>,
    /// 128-bit file ID (`None` if unreported/all-zero).
    pub file_id: Option<[u8; 16]>,
    /// `(journal_id, usn)` on a volume with an active change journal.
    pub usn: Option<(u64, i64)>,
    /// Creation timestamp.
    pub creation: FileTime,
    /// Last write timestamp.
    pub last_write: FileTime,
    /// Last metadata/content change timestamp.
    pub change: FileTime,
    /// Last access timestamp.
    pub last_access: FileTime,
    /// File attributes.
    pub attributes: FileAttributes,
}

/// Maximum number of hard-link names retained in [`HardLinks::names`].
pub const MAX_HARD_LINK_NAMES: usize = 16;

/// Hard-link count and volume-relative names for one file.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HardLinks {
    /// Link count (`FILE_STANDARD_INFO.NumberOfLinks`).
    pub count: u32,
    /// Up to [`MAX_HARD_LINK_NAMES`] volume-relative names (empty when `count == 1`).
    pub names: Vec<String>,
    /// True if more links exist than listed or enumeration was incomplete.
    pub truncated: bool,
}

impl HardLinks {
    /// Builds [`HardLinks`], capping `names` to [`MAX_HARD_LINK_NAMES`] and computing `truncated`.
    #[must_use]
    pub fn new(count: u32, mut names: Vec<String>, complete: bool) -> Self {
        let cut = names.len() > MAX_HARD_LINK_NAMES;
        names.truncate(MAX_HARD_LINK_NAMES);
        let listed = u32::try_from(names.len()).unwrap_or(u32::MAX);
        Self {
            count,
            truncated: count > 1 && (cut || !complete || listed < count),
            names,
        }
    }

    /// Returns whether the file has more than one hard link.
    #[must_use]
    pub const fn has_other_names(&self) -> bool {
        self.count > 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_and_hard_links() {
        let a = FileAttributes(0x0000_0007);
        assert!(a.readonly() && a.hidden() && a.system());
        assert!(!a.sparse() && !a.encrypted() && !a.compressed() && !a.is_placeholder());
        let b = FileAttributes(0x0000_0200 | 0x0000_0800 | 0x0000_4000 | 0x0000_0400 | 0x10);
        assert!(
            b.sparse() && b.compressed() && b.encrypted() && b.reparse_point() && b.directory()
        );
        for bit in [
            FileAttributes::OFFLINE,
            FileAttributes::RECALL_ON_OPEN,
            FileAttributes::RECALL_ON_DATA_ACCESS,
        ] {
            assert!(FileAttributes(bit).is_placeholder(), "{bit:#x}");
        }
        assert!(FileAttributes(FileAttributes::RECALL_ON_OPEN).recall_on_open());
        assert!(FileAttributes(FileAttributes::RECALL_ON_DATA_ACCESS).recall_on_data_access());
        assert!(FileAttributes(FileAttributes::OFFLINE).offline());

        let names = |n: usize| (0..n).map(|i| format!(r"\d\{i}.exe")).collect::<Vec<_>>();
        let one = HardLinks::new(1, Vec::new(), true);
        assert!(!one.truncated && !one.has_other_names());
        let all = HardLinks::new(3, names(3), true);
        assert!(!all.truncated && all.has_other_names() && all.names.len() == 3);
        assert!(!HardLinks::new(16, names(16), true).truncated);
        let many = HardLinks::new(30, names(30), true);
        assert_eq!(many.names.len(), MAX_HARD_LINK_NAMES);
        assert!(many.truncated && HardLinks::new(30, names(16), true).truncated);
        assert!(
            HardLinks::new(3, names(2), true).truncated
                && HardLinks::new(3, names(3), false).truncated
        );
        assert!(HardLinks::new(2, Vec::new(), false).truncated);
    }
}
