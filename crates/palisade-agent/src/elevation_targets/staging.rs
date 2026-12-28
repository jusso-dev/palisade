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
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use palisade_core::platform::{FileSystem, OpenFile, PlatformError, UtcTime};
use palisade_fileid::fsctx::acl::{
    Ancestor, EvaluationOptions, ObjectKind, SecurityDescriptor, assess_path, evaluate,
};
use palisade_policy::elevation_targets::normalize_path;
use sha2::{Digest as _, Sha256};

/// The staging cache's security: owned by Administrators, full control for
/// `SYSTEM` and Administrators only, not inherited from the parent.
pub const STAGING_DIR_SDDL: &str = "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// The largest package the agent stages: 8 GiB.
pub const MAX_STAGED_BYTES: u64 = 8 << 30;

/// Maximum bytes [`DiskStagingSink::read_back`] will buffer in memory for
/// callers that invoke it directly; [`InstallerStager::stage`] streams via
/// [`StagingSink::write_and_hash`] and never buffers the full file.
const MAX_READ_BACK_BYTES: u64 = 64 << 20;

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

    /// Streams chunks yielded by `read_chunk` to `file` (bounded by
    /// `max_bytes`), then verifies the written copy by computing its lowercase
    /// hex SHA-256 and verified byte length.
    ///
    /// The default implementation delegates to [`Self::create_file`],
    /// [`Self::append`], and [`Self::read_back`] for in-memory test sinks.
    /// [`DiskStagingSink`] overrides this to perform creation, streaming
    /// writes, sync, rewind, and bounded streaming SHA-256 verification on a
    /// single `create_new(true)` reparse-point-rejecting file handle.
    fn write_and_hash(
        &mut self,
        file: &Path,
        max_bytes: u64,
        mut read_chunk: impl FnMut(&mut [u8]) -> Result<usize, StagingError>,
    ) -> Result<(String, u64), StagingError>
    where
        Self: Sized,
    {
        self.create_file(file).map_err(StagingError::Sink)?;
        let mut buf = vec![0u8; CHUNK];
        let mut offset = 0u64;
        loop {
            let n = match read_chunk(&mut buf) {
                Ok(n) => n,
                Err(e) => {
                    let _ = self.remove(file);
                    return Err(e);
                }
            };
            let Some(chunk) = buf.get(..n).filter(|c| !c.is_empty()) else {
                break;
            };
            offset = offset.saturating_add(n as u64);
            if offset > max_bytes {
                let _ = self.remove(file);
                return Err(StagingError::TooLarge(offset));
            }
            if let Err(e) = self.append(file, chunk) {
                let _ = self.remove(file);
                return Err(StagingError::Sink(e));
            }
        }
        let back = self.read_back(file).map_err(StagingError::Sink)?;
        let back_len = u64::try_from(back.len()).unwrap_or(u64::MAX);
        if back_len > max_bytes {
            let _ = self.remove(file);
            return Err(StagingError::TooLarge(back_len));
        }
        Ok((hex(&Sha256::digest(&back)), back_len))
    }
}

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

fn is_reparse_or_symlink(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn reject_reparse_components(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        let mut prefix = PathBuf::new();
        for comp in path.components() {
            prefix.push(comp.as_os_str());
            if matches!(
                comp,
                std::path::Component::Prefix(_) | std::path::Component::RootDir
            ) {
                continue;
            }
            match std::fs::symlink_metadata(&prefix) {
                Ok(meta) => {
                    if is_reparse_or_symlink(&meta) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "refusing symlink or reparse point in staging path",
                        ));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                Err(e) => return Err(e),
            }
        }
    }
    #[cfg(not(windows))]
    {
        match std::fs::symlink_metadata(path) {
            Ok(meta) if is_reparse_or_symlink(&meta) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing symlink in staging path",
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn verify_regular_handle(file: &std::fs::File) -> io::Result<()> {
    let meta = file.metadata()?;
    if is_reparse_or_symlink(&meta) || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "staging target is not a regular file",
        ));
    }
    Ok(())
}

fn open_create_new_no_reparse(file: &Path, read: bool) -> io::Result<std::fs::File> {
    reject_reparse_components(file)?;
    match std::fs::symlink_metadata(file) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) || !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing non-file or reparse point at staging target",
                ));
            }
            std::fs::remove_file(file)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(read).write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let handle = opts.open(file)?;
    verify_regular_handle(&handle)?;
    Ok(handle)
}

fn open_existing_no_reparse(file: &Path, read: bool, append: bool) -> io::Result<std::fs::File> {
    reject_reparse_components(file)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(read).append(append);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let handle = opts.open(file)?;
    verify_regular_handle(&handle)?;
    Ok(handle)
}

fn hash_handle_bounded(file: &mut std::fs::File, max_bytes: u64) -> io::Result<(String, u64)> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        let Some(chunk) = buf.get(..n).filter(|c| !c.is_empty()) else {
            break;
        };
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "staged file exceeded maximum allowed size during verification",
            ));
        }
        hasher.update(chunk);
    }
    Ok((hex(&hasher.finalize()), total))
}

/// The staging sink on the local disk. On Windows it applies
/// [`STAGING_DIR_SDDL`] to the cache folder and reads it back.
#[derive(Debug, Default, Clone, Copy)]
pub struct DiskStagingSink;

impl StagingSink for DiskStagingSink {
    fn create_admin_only_dir(&mut self, dir: &Path) -> io::Result<()> {
        reject_reparse_components(dir)?;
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
        reject_reparse_components(dir)?;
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
        let _ = open_create_new_no_reparse(file, false)?;
        Ok(())
    }

    fn append(&mut self, file: &Path, data: &[u8]) -> io::Result<()> {
        open_existing_no_reparse(file, false, true)?.write_all(data)
    }

    fn read_back(&mut self, file: &Path) -> io::Result<Vec<u8>> {
        let handle = open_existing_no_reparse(file, true, false)?;
        let mut out = Vec::new();
        handle
            .take(MAX_READ_BACK_BYTES.saturating_add(1))
            .read_to_end(&mut out)?;
        if u64::try_from(out.len()).unwrap_or(u64::MAX) > MAX_READ_BACK_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "staged file exceeds in-memory read_back cap; use streaming verification",
            ));
        }
        Ok(out)
    }

    fn remove(&mut self, file: &Path) -> io::Result<()> {
        std::fs::remove_file(file)
    }

    fn write_and_hash(
        &mut self,
        file: &Path,
        max_bytes: u64,
        mut read_chunk: impl FnMut(&mut [u8]) -> Result<usize, StagingError>,
    ) -> Result<(String, u64), StagingError> {
        let mut handle = open_create_new_no_reparse(file, true).map_err(StagingError::Sink)?;
        let mut buf = vec![0u8; CHUNK];
        let mut written = 0u64;
        loop {
            let n = match read_chunk(&mut buf) {
                Ok(n) => n,
                Err(e) => {
                    drop(handle);
                    let _ = self.remove(file);
                    return Err(e);
                }
            };
            let Some(chunk) = buf.get(..n).filter(|c| !c.is_empty()) else {
                break;
            };
            written = written.saturating_add(n as u64);
            if written > max_bytes {
                drop(handle);
                let _ = self.remove(file);
                return Err(StagingError::TooLarge(written));
            }
            if let Err(e) = handle.write_all(chunk) {
                drop(handle);
                let _ = self.remove(file);
                return Err(StagingError::Sink(e));
            }
        }
        if let Err(e) = handle.sync_all() {
            drop(handle);
            let _ = self.remove(file);
            return Err(StagingError::Sink(e));
        }
        match hash_handle_bounded(&mut handle, max_bytes) {
            Ok((digest, verified_len)) if verified_len == written => Ok((digest, verified_len)),
            Ok(_) => {
                drop(handle);
                let _ = self.remove(file);
                Err(StagingError::CopyMismatch)
            }
            Err(e) => {
                drop(handle);
                let _ = self.remove(file);
                Err(StagingError::Sink(e))
            }
        }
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
        self.verify_staging_hierarchy(&dir)?;
        let target = dir.join(name);
        let mut file = fs.open(source).map_err(StagingError::Source)?;
        let mut offset = 0u64;
        let (staged_hash, staged_size) =
            self.sink.write_and_hash(&target, MAX_STAGED_BYTES, |buf| {
                let n = file.read_at(offset, buf).map_err(StagingError::Source)?;
                offset = offset.saturating_add(n as u64);
                Ok(n)
            })?;
        if staged_hash != actual || staged_size != size {
            let _ = self.sink.remove(&target);
            return Err(StagingError::CopyMismatch);
        }
        Ok(StagedInstaller {
            path: target,
            sha256: actual,
            size,
        })
    }

    /// Verifies DACLs for the per-hash directory `dir`, `self.root`, and every
    /// ancestor directory above `self.root` so a non-admin cannot swap or
    /// tamper with any directory in the staging hierarchy.
    fn verify_staging_hierarchy(&mut self, dir: &Path) -> Result<(), StagingError> {
        let dir_desc = self.sink.dir_descriptor(dir).map_err(StagingError::Sink)?;
        if !staging_dir_is_secure(dir_desc.as_deref(), self.require_descriptor) {
            return Err(StagingError::InsecureStagingDir);
        }
        let root_desc = self
            .sink
            .dir_descriptor(&self.root)
            .map_err(StagingError::Sink)?;
        if !staging_dir_is_secure(root_desc.as_deref(), self.require_descriptor) {
            return Err(StagingError::InsecureStagingDir);
        }
        let parsed_root = root_desc
            .as_deref()
            .and_then(|bytes| SecurityDescriptor::from_self_relative(bytes).ok());
        let mut ancestors = Vec::new();
        for ancestor in self
            .root
            .ancestors()
            .skip(1)
            .filter(|p| !p.as_os_str().is_empty())
        {
            let ancestor_desc = self
                .sink
                .dir_descriptor(ancestor)
                .map_err(StagingError::Sink)?;
            if ancestor_desc.is_none() && !self.require_descriptor {
                continue;
            }
            let parsed = ancestor_desc
                .as_deref()
                .and_then(|bytes| SecurityDescriptor::from_self_relative(bytes).ok());
            ancestors.push(Ancestor {
                path: ancestor.to_string_lossy().into_owned(),
                descriptor: parsed,
            });
        }
        if (self.require_descriptor || parsed_root.is_some() || !ancestors.is_empty())
            && let Some(root_sd) = parsed_root.as_ref()
            && assess_path(
                Some(root_sd),
                ObjectKind::Directory,
                &ancestors,
                &EvaluationOptions::default(),
            )
            .path_user_writable()
        {
            return Err(StagingError::InsecureStagingDir);
        }
        Ok(())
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

#[cfg(test)]
mod unit_tests {
    use super::*;
    use palisade_core::test_util::{MockFile, MockFileSystem};
    use palisade_fileid::fsctx::acl::{Ace, mask};
    use palisade_fileid::fsctx::sid::well_known;

    fn admin_only_sd() -> Vec<u8> {
        SecurityDescriptor::new(
            Some(well_known::ADMINISTRATORS),
            Some(vec![
                Ace::allow(well_known::LOCAL_SYSTEM, mask::FILE_ALL_ACCESS),
                Ace::allow(well_known::ADMINISTRATORS, mask::FILE_ALL_ACCESS),
            ]),
        )
        .to_self_relative()
        .unwrap()
    }

    fn user_writable_sd() -> Vec<u8> {
        SecurityDescriptor::new(
            Some(well_known::ADMINISTRATORS),
            Some(vec![
                Ace::allow(well_known::LOCAL_SYSTEM, mask::FILE_ALL_ACCESS),
                Ace::allow(well_known::USERS, mask::FILE_ALL_ACCESS),
            ]),
        )
        .to_self_relative()
        .unwrap()
    }

    #[derive(Default)]
    struct PerPathSink {
        descriptors: BTreeMap<PathBuf, Vec<u8>>,
        files: BTreeMap<PathBuf, Vec<u8>>,
    }

    impl StagingSink for PerPathSink {
        fn create_admin_only_dir(&mut self, _dir: &Path) -> io::Result<()> {
            Ok(())
        }
        fn dir_descriptor(&mut self, dir: &Path) -> io::Result<Option<Vec<u8>>> {
            Ok(self.descriptors.get(dir).cloned())
        }
        fn create_file(&mut self, file: &Path) -> io::Result<()> {
            self.files.insert(file.to_owned(), Vec::new());
            Ok(())
        }
        fn append(&mut self, file: &Path, data: &[u8]) -> io::Result<()> {
            self.files.entry(file.to_owned()).or_default().extend(data);
            Ok(())
        }
        fn read_back(&mut self, file: &Path) -> io::Result<Vec<u8>> {
            Ok(self.files.get(file).cloned().unwrap_or_default())
        }
        fn remove(&mut self, file: &Path) -> io::Result<()> {
            self.files.remove(file);
            Ok(())
        }
    }

    #[test]
    fn stager_verifies_root_and_ancestor_dacls() {
        let pkg_data = b"installer payload";
        let hash = hex(&Sha256::digest(pkg_data));
        let mut fs = MockFileSystem::new();
        fs.insert(r"C:\src\app.msi", MockFile::new(pkg_data));

        let root = PathBuf::from("parent").join("staging");
        let per_hash = root.join(&hash);

        // 1. Subdir is admin-only, but root is user-writable -> refused.
        let mut bad_root = PerPathSink::default();
        bad_root
            .descriptors
            .insert(per_hash.clone(), admin_only_sd());
        bad_root
            .descriptors
            .insert(root.clone(), user_writable_sd());
        bad_root
            .descriptors
            .insert(PathBuf::from("parent"), admin_only_sd());
        let mut stager = InstallerStager::new(&root, bad_root).require_descriptor(true);
        assert!(matches!(
            stager.stage(&fs, r"C:\src\app.msi", &hash),
            Err(StagingError::InsecureStagingDir)
        ));

        // 2. Subdir and root are admin-only, but ancestor is user-writable -> refused.
        let mut bad_ancestor = PerPathSink::default();
        bad_ancestor
            .descriptors
            .insert(per_hash.clone(), admin_only_sd());
        bad_ancestor
            .descriptors
            .insert(root.clone(), admin_only_sd());
        bad_ancestor
            .descriptors
            .insert(PathBuf::from("parent"), user_writable_sd());
        let mut stager = InstallerStager::new(&root, bad_ancestor).require_descriptor(true);
        assert!(matches!(
            stager.stage(&fs, r"C:\src\app.msi", &hash),
            Err(StagingError::InsecureStagingDir)
        ));

        // 3. Entire hierarchy admin-only -> succeeds.
        let mut all_ok = PerPathSink::default();
        all_ok.descriptors.insert(per_hash, admin_only_sd());
        all_ok.descriptors.insert(root.clone(), admin_only_sd());
        all_ok
            .descriptors
            .insert(PathBuf::from("parent"), admin_only_sd());
        let mut stager = InstallerStager::new(&root, all_ok).require_descriptor(true);
        assert!(stager.stage(&fs, r"C:\src\app.msi", &hash).is_ok());
    }

    #[test]
    fn disk_staging_sink_streams_on_single_handle_enforces_bound_and_rejects_symlinks() {
        let dir =
            std::env::temp_dir().join(format!("palisade-staging-stream-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut sink = DiskStagingSink;
        sink.create_admin_only_dir(&dir).unwrap();

        let target = dir.join("pkg.msi");
        let payload = b"streaming-installer-bytes-0123456789";
        let mut pos = 0usize;
        let (digest, len) = sink
            .write_and_hash(&target, 1024, |buf| {
                let rem = &payload[pos..];
                let n = rem.len().min(7).min(buf.len());
                buf[..n].copy_from_slice(&rem[..n]);
                pos += n;
                Ok(n)
            })
            .unwrap();
        assert_eq!(digest, hex(&Sha256::digest(payload)));
        assert_eq!(len, payload.len() as u64);

        // Exceeding max_bytes fails closed and removes the partial file.
        let oversized = dir.join("too-big.msi");
        let mut sent = false;
        let err = sink
            .write_and_hash(&oversized, 8, |buf| {
                if sent {
                    return Ok(0);
                }
                sent = true;
                buf[..16].copy_from_slice(&[0x41; 16]);
                Ok(16)
            })
            .unwrap_err();
        assert!(matches!(err, StagingError::TooLarge(16)));
        assert!(!oversized.exists());

        #[cfg(unix)]
        {
            let outside = dir.join("outside.bin");
            std::fs::write(&outside, b"do-not-overwrite").unwrap();
            let link = dir.join("link.msi");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            assert!(sink.create_file(&link).is_err());
            let mut called = false;
            assert!(matches!(
                sink.write_and_hash(&link, 1024, |buf| {
                    if called {
                        return Ok(0);
                    }
                    called = true;
                    buf[..4].copy_from_slice(b"evil");
                    Ok(4)
                }),
                Err(StagingError::Sink(_))
            ));
            assert_eq!(std::fs::read(&outside).unwrap(), b"do-not-overwrite");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
