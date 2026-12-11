//! Installer staging and temp-file protection (#152).
//!
//! Before an elevated installer runs, the agent copies the package into an
//! administrators-only staging cache, so the user cannot swap the file
//! between the decision and the launch. The copy is hash-verified twice:
//! the source must still have the hash the decision was made on, and the
//! staged copy must read back with the same hash. The installer is then
//! launched from the staged path.
//!
//! While the elevated tree runs, files it extracts to temp folders are
//! protected from non-elevated writers and deleters until the tree exits,
//! plus a grace period. [`ProtectionLedger`] is that state: the file-system
//! filter (E08) asks it whether a path is protected. Without the filter,
//! the staging cache is the fallback protection.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use palisade_core::platform::{FileSystem, OpenFile, PlatformError, UtcTime};
use palisade_fileid::fsctx::acl::{EvaluationOptions, ObjectKind, SecurityDescriptor, evaluate};
use palisade_policy::elevation_targets::normalize_path;
use sha2::{Digest as _, Sha256};

/// The staging cache's security: owned by Administrators, full control for
/// `SYSTEM` and Administrators only, not inherited from the parent.
pub const STAGING_DIR_SDDL: &str = "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// The largest package the agent stages: 8 GiB.
pub const MAX_STAGED_BYTES: u64 = 8 << 30;

/// The read size while hashing and copying.
const CHUNK: usize = 1 << 20;

/// Why staging failed. Every failure refuses the elevation.
#[derive(Debug)]
pub enum StagingError {
    /// The source could not be read.
    Source(PlatformError),
    /// The source is larger than [`MAX_STAGED_BYTES`].
    TooLarge(u64),
    /// The source's hash is not the one the decision was made on.
    SourceChanged {
        /// The hash the decision used.
        expected: String,
        /// The hash read now.
        actual: String,
    },
    /// The staging cache could not be written or read back.
    Sink(io::Error),
    /// The staging cache is writable by non-administrators.
    InsecureStagingDir,
    /// The staged copy does not read back with the expected hash.
    CopyMismatch,
    /// The file name is unusable (empty, or has a path separator).
    BadName,
}

impl fmt::Display for StagingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source(e) => write!(f, "cannot read the installer: {e}"),
            Self::TooLarge(n) => write!(f, "the installer is too large to stage ({n} bytes)"),
            Self::SourceChanged { expected, actual } => write!(
                f,
                "the installer changed after the decision (expected {expected}, found {actual})"
            ),
            Self::Sink(e) => write!(f, "cannot write the staging cache: {e}"),
            Self::InsecureStagingDir => {
                f.write_str("the staging cache is writable by non-administrators")
            }
            Self::CopyMismatch => f.write_str("the staged copy does not match the installer"),
            Self::BadName => f.write_str("the installer file name is not usable"),
        }
    }
}

impl std::error::Error for StagingError {}

/// Where staged packages are written: the I/O seam, so staging logic is
/// tested without touching the disk.
pub trait StagingSink {
    /// Creates `dir` (and its parents) with [`STAGING_DIR_SDDL`] applied.
    fn create_admin_only_dir(&mut self, dir: &Path) -> io::Result<()>;
    /// The self-relative security descriptor of `dir`, `None` where the
    /// file system has none.
    fn dir_descriptor(&mut self, dir: &Path) -> io::Result<Option<Vec<u8>>>;
    /// Creates (or replaces) `file` with `data` appended in chunks.
    fn create_file(&mut self, file: &Path) -> io::Result<()>;
    /// Appends a chunk to `file`.
    fn append(&mut self, file: &Path, data: &[u8]) -> io::Result<()>;
    /// Reads `file` back in full, for verification.
    fn read_back(&mut self, file: &Path) -> io::Result<Vec<u8>>;
    /// Removes `file`.
    fn remove(&mut self, file: &Path) -> io::Result<()>;
}

/// The staging sink on the local disk. On Windows it applies
/// [`STAGING_DIR_SDDL`] to the cache folder and reads it back.
#[derive(Debug, Default, Clone, Copy)]
pub struct DiskStagingSink;

impl StagingSink for DiskStagingSink {
    fn create_admin_only_dir(&mut self, dir: &Path) -> io::Result<()> {
        std::fs::create_dir_all(dir)?;
        #[cfg(windows)]
        crate::ffi::security::apply(
            &dir.to_string_lossy(),
            crate::ffi::security::ObjectType::File,
            STAGING_DIR_SDDL,
        )?;
        Ok(())
    }

    fn dir_descriptor(&mut self, dir: &Path) -> io::Result<Option<Vec<u8>>> {
        #[cfg(windows)]
        {
            crate::ffi::security::read(
                &dir.to_string_lossy(),
                crate::ffi::security::ObjectType::File,
            )
            .map(Some)
        }
        #[cfg(not(windows))]
        {
            let _ = dir;
            Ok(None)
        }
    }

    fn create_file(&mut self, file: &Path) -> io::Result<()> {
        std::fs::write(file, [])
    }

    fn append(&mut self, file: &Path, data: &[u8]) -> io::Result<()> {
        use std::io::Write as _;
        std::fs::OpenOptions::new()
            .append(true)
            .open(file)?
            .write_all(data)
    }

    fn read_back(&mut self, file: &Path) -> io::Result<Vec<u8>> {
        std::fs::read(file)
    }

    fn remove(&mut self, file: &Path) -> io::Result<()> {
        std::fs::remove_file(file)
    }
}

/// A package staged for an elevated launch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedInstaller {
    /// The staged copy, to launch.
    pub path: PathBuf,
    /// Its SHA-256, in lowercase hex.
    pub sha256: String,
    /// Its size in bytes.
    pub size: u64,
}

/// Whether a staging folder's descriptor keeps non-administrators out.
/// An absent or unreadable descriptor fails closed, except where the
/// platform has none at all (`require_descriptor == false`, portable
/// development hosts).
#[must_use]
pub fn staging_dir_is_secure(descriptor: Option<&[u8]>, require_descriptor: bool) -> bool {
    match descriptor {
        None => !require_descriptor,
        Some(bytes) => SecurityDescriptor::from_self_relative(bytes).is_ok_and(|sd| {
            !evaluate(&sd, ObjectKind::Directory, &EvaluationOptions::default()).user_writable()
        }),
    }
}

/// Hex SHA-256 of a file read through the platform file system, refusing
/// files above `max` bytes.
pub fn hash_file<F: FileSystem>(
    fs: &F,
    path: &str,
    max: u64,
) -> Result<(String, u64), StagingError> {
    let mut file = fs.open(path).map_err(StagingError::Source)?;
    let size = file.metadata().map_err(StagingError::Source)?.size;
    if size > max {
        return Err(StagingError::TooLarge(size));
    }
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut offset = 0u64;
    loop {
        let n = file
            .read_at(offset, &mut buf)
            .map_err(StagingError::Source)?;
        let Some(chunk) = buf.get(..n).filter(|c| !c.is_empty()) else {
            break;
        };
        hasher.update(chunk);
        offset += n as u64;
        if offset > max {
            return Err(StagingError::TooLarge(offset));
        }
    }
    Ok((hex(&hasher.finalize()), offset))
}

/// Lowercase hex of `bytes`.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// Stages installers into an administrators-only cache.
#[derive(Debug)]
pub struct InstallerStager<S: StagingSink> {
    root: PathBuf,
    sink: S,
    require_descriptor: bool,
}

impl<S: StagingSink> InstallerStager<S> {
    /// A stager writing under `root` (such as
    /// `%ProgramData%\Palisade\staging`). On Windows the cache's
    /// descriptor must be readable and admin-only.
    pub fn new(root: impl Into<PathBuf>, sink: S) -> Self {
        Self {
            root: root.into(),
            sink,
            require_descriptor: cfg!(windows),
        }
    }

    /// Whether a missing descriptor fails the staging (on by default on
    /// Windows).
    #[must_use]
    pub const fn require_descriptor(mut self, require: bool) -> Self {
        self.require_descriptor = require;
        self
    }

    /// The sink, for inspection.
    pub const fn sink(&self) -> &S {
        &self.sink
    }

    /// Copies `source` into `<root>\<sha256>\<file name>`, after checking
    /// that it still has `expected_sha256` and that the cache is secure,
    /// then reads the copy back to verify it. A failed copy is removed.
    pub fn stage<F: FileSystem>(
        &mut self,
        fs: &F,
        source: &str,
        expected_sha256: &str,
    ) -> Result<StagedInstaller, StagingError> {
        let name = palisade_policy::elevation_targets::file_name(source);
        if name.is_empty() || name == "." || name == ".." {
            return Err(StagingError::BadName);
        }
        let (actual, size) = hash_file(fs, source, MAX_STAGED_BYTES)?;
        if !actual.eq_ignore_ascii_case(expected_sha256) {
            return Err(StagingError::SourceChanged {
                expected: expected_sha256.to_ascii_lowercase(),
                actual,
            });
        }
        let dir = self.root.join(&actual);
        self.sink
            .create_admin_only_dir(&dir)
            .map_err(StagingError::Sink)?;
        let descriptor = self.sink.dir_descriptor(&dir).map_err(StagingError::Sink)?;
        if !staging_dir_is_secure(descriptor.as_deref(), self.require_descriptor) {
            return Err(StagingError::InsecureStagingDir);
        }
        let target = dir.join(name);
        self.copy(fs, source, &target)?;
        let back = self.sink.read_back(&target).map_err(StagingError::Sink)?;
        if hex(&Sha256::digest(&back)) != actual {
            let _ = self.sink.remove(&target);
            return Err(StagingError::CopyMismatch);
        }
        Ok(StagedInstaller {
            path: target,
            sha256: actual,
            size,
        })
    }

    fn copy<F: FileSystem>(
        &mut self,
        fs: &F,
        source: &str,
        target: &Path,
    ) -> Result<(), StagingError> {
        let mut file = fs.open(source).map_err(StagingError::Source)?;
        self.sink.create_file(target).map_err(StagingError::Sink)?;
        let mut buf = vec![0u8; CHUNK];
        let mut offset = 0u64;
        loop {
            let n = file
                .read_at(offset, &mut buf)
                .map_err(StagingError::Source)?;
            let Some(chunk) = buf.get(..n).filter(|c| !c.is_empty()) else {
                return Ok(());
            };
            self.sink
                .append(target, chunk)
                .map_err(StagingError::Sink)?;
            offset += n as u64;
            if offset > MAX_STAGED_BYTES {
                let _ = self.sink.remove(target);
                return Err(StagingError::TooLarge(offset));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Temp-file protection
// ---------------------------------------------------------------------------

/// The state of one protected installer tree.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ProtectedTree {
    /// Normalised protected file paths.
    paths: Vec<String>,
    /// When protection ends: `None` while the tree runs, or until reboot.
    until: Option<UtcTime>,
}

/// Protection of files extracted by elevated installer trees.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtectionLedger {
    trees: BTreeMap<u64, ProtectedTree>,
}

impl ProtectionLedger {
    /// An empty ledger.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts protecting an elevated tree's files.
    pub fn begin(&mut self, tree: u64) {
        self.trees.entry(tree).or_insert(ProtectedTree {
            paths: Vec::new(),
            until: None,
        });
    }

    /// Records a file the tree wrote. Ignored for an unknown tree.
    pub fn record(&mut self, tree: u64, path: &str) {
        if let Some(t) = self.trees.get_mut(&tree) {
            let p = normalize_path(path);
            if !t.paths.contains(&p) {
                t.paths.push(p);
            }
        }
    }

    /// The tree exited at `now`: protection lasts `grace_secs` more.
    pub fn tree_exited(&mut self, tree: u64, now: UtcTime, grace_secs: u64) {
        if let Some(t) = self.trees.get_mut(&tree) {
            let micros = i64::try_from(grace_secs.saturating_mul(1_000_000)).unwrap_or(i64::MAX);
            t.until = Some(now.saturating_add_micros(micros));
        }
    }

    /// Whether `path` is protected at `now` from non-elevated writers.
    #[must_use]
    pub fn is_protected(&self, path: &str, now: UtcTime) -> bool {
        let p = normalize_path(path);
        self.trees
            .values()
            .any(|t| t.until.is_none_or(|u| now < u) && t.paths.contains(&p))
    }

    /// Drops trees whose protection has ended. Returns how many.
    pub fn expire(&mut self, now: UtcTime) -> usize {
        let before = self.trees.len();
        self.trees.retain(|_, t| t.until.is_none_or(|u| now < u));
        before - self.trees.len()
    }

    /// The number of trees tracked.
    #[must_use]
    pub fn len(&self) -> usize {
        self.trees.len()
    }

    /// Whether no tree is tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.trees.is_empty()
    }
}
