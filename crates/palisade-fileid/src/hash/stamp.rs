//! File stamps identifying one version of a file for the hash cache (#46).

#![forbid(unsafe_code)]

use std::fmt;

/// Raw Windows `FILETIME` (100-ns intervals since 1601-01-01 UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FileTime(pub u64);

/// Identity and change-tracking markers for one version of a file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum FileKey {
    /// Journal-backed key from a volume with an active USN journal.
    Strong {
        /// 64-bit volume serial number (`FileIdInfo`).
        volume_serial: u64,
        /// 128-bit file ID.
        file_id: [u8; 16],
        /// Volume change journal ID (`UsnJournalID`).
        usn_journal_id: u64,
        /// File's last update sequence number.
        usn: i64,
        /// Last-write timestamp.
        last_write: FileTime,
        /// Default data stream size in bytes.
        size: u64,
    },
    /// Fallback key for volumes without a change journal (timestamps can be spoofed).
    Weak {
        /// Normalised match-key path.
        path: String,
        /// Default data stream size in bytes.
        size: u64,
        /// Last-write timestamp.
        last_write: FileTime,
        /// Creation timestamp.
        creation: FileTime,
    },
}

impl FileKey {
    /// Returns whether this is a fallback weak key without a USN journal.
    #[must_use]
    pub const fn is_weak(&self) -> bool {
        matches!(self, Self::Weak { .. })
    }

    /// File size recorded in the key.
    #[must_use]
    pub const fn size(&self) -> u64 {
        match self {
            Self::Strong { size, .. } | Self::Weak { size, .. } => *size,
        }
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Strong {
                volume_serial,
                file_id,
                usn_journal_id,
                usn,
                last_write,
                size,
            } => {
                out.push(1);
                out.extend_from_slice(&volume_serial.to_le_bytes());
                out.extend_from_slice(file_id);
                out.extend_from_slice(&usn_journal_id.to_le_bytes());
                out.extend_from_slice(&usn.to_le_bytes());
                out.extend_from_slice(&last_write.0.to_le_bytes());
                out.extend_from_slice(&size.to_le_bytes());
            }
            Self::Weak {
                path,
                size,
                last_write,
                creation,
            } => {
                out.push(2);
                out.extend_from_slice(&u64::try_from(path.len()).unwrap_or(u64::MAX).to_le_bytes());
                out.extend_from_slice(path.as_bytes());
                out.extend_from_slice(&size.to_le_bytes());
                out.extend_from_slice(&last_write.0.to_le_bytes());
                out.extend_from_slice(&creation.0.to_le_bytes());
            }
        }
    }

    pub(crate) fn weight(&self) -> usize {
        match self {
            Self::Strong { .. } => 56,
            Self::Weak { path, .. } => 32usize.saturating_add(path.len()),
        }
    }
}

impl fmt::Display for FileKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Strong {
                volume_serial,
                file_id,
                usn,
                size,
                ..
            } => {
                write!(f, "volume {volume_serial:016x} file ")?;
                for b in file_id {
                    write!(f, "{b:02x}")?;
                }
                write!(f, " usn {usn} size {size}")
            }
            Self::Weak { path, size, .. } => write!(f, "{path} size {size} (weak key)"),
        }
    }
}

/// Handle-based file opener and [`FileKey`] reader implemented by the OS backend (#54).
pub trait FileStamp {
    /// Opened file handle type.
    type File;
    /// Backend error type.
    type Error;

    /// Opens `path` for reading.
    fn open(&self, path: &str) -> Result<Self::File, Self::Error>;
    /// Reads the current [`FileKey`] from the opened `file`.
    fn stamp(&self, file: &Self::File) -> Result<FileKey, Self::Error>;
    /// Rewinds `file` to offset 0 before a hashing attempt.
    fn rewind(&self, file: &Self::File) -> Result<(), Self::Error>;
}
