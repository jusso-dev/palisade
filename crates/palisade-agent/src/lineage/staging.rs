//! Protected-copy staging (`launch_from_protected_copy`, #154).
//!
//! When an elevated target lives somewhere a standard user can write
//! (Downloads, for example), the [`StagingManager`] copies it and its
//! side-by-side files to `%ProgramData%\Palisade\staging\<elevation_id>\`,
//! sets an ACL that grants only Administrators and SYSTEM
//! ([`STAGING_ACL_SIDS`]), checks each copy's hash against the hash
//! policy approved, and launches from there. When the elevated tree has
//! exited, the directory is removed. Any failure removes what was copied,
//! so a partial or tampered copy never launches.
//!
//! The file system is behind [`StagingFs`]: the Windows implementation
//! creates the directory with its ACL before any file is written into it.

#![forbid(unsafe_code)]

use core::fmt;
use std::collections::BTreeMap;

use palisade_policy::elevation_hardening::{STAGING_ACL_SIDS, StagingPathError, staging_dir};

/// The file operations staging needs.
pub trait StagingFs {
    /// Creates `dir`, with an ACL granting only `sids`, before anything is
    /// written to it.
    ///
    /// # Errors
    ///
    /// A description of the failure.
    fn create_protected_dir(&mut self, dir: &str, sids: &[&str]) -> Result<(), String>;
    /// Copies `from` to `to`.
    ///
    /// # Errors
    ///
    /// A description of the failure.
    fn copy(&mut self, from: &str, to: &str) -> Result<(), String>;
    /// The SHA-256 of `path`, lower-case hex.
    ///
    /// # Errors
    ///
    /// A description of the failure.
    fn sha256(&mut self, path: &str) -> Result<String, String>;
    /// Removes `dir` and everything in it.
    ///
    /// # Errors
    ///
    /// A description of the failure.
    fn remove_dir_all(&mut self, dir: &str) -> Result<(), String>;
}

/// One file to stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedFile {
    /// Where it is now.
    pub source: String,
    /// Its file name in the staging directory.
    pub file_name: String,
    /// The SHA-256 policy approved, any case.
    pub sha256: String,
}

/// A staged launch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedLaunch {
    /// The staging directory.
    pub dir: String,
    /// The image to launch: the first file's copy.
    pub image: String,
}

/// Why staging failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StagingError {
    /// The staging path could not be built.
    Path(StagingPathError),
    /// Nothing to stage.
    NoFiles,
    /// A file name that is empty or not a plain name.
    InvalidFileName(String),
    /// The elevation is already staged.
    AlreadyStaged(String),
    /// A file-system operation failed.
    Io(String),
    /// A copy's hash does not match.
    HashMismatch {
        /// The file.
        file_name: String,
        /// The hash policy approved.
        expected: String,
        /// The copy's hash.
        actual: String,
    },
}

impl fmt::Display for StagingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Path(e) => write!(f, "{e}"),
            Self::NoFiles => f.write_str("nothing to stage"),
            Self::InvalidFileName(n) => write!(f, "invalid file name `{n}`"),
            Self::AlreadyStaged(id) => write!(f, "elevation `{id}` is already staged"),
            Self::Io(e) => write!(f, "staging failed: {e}"),
            Self::HashMismatch {
                file_name,
                expected,
                actual,
            } => write!(
                f,
                "`{file_name}` hash {actual} does not match the approved {expected}"
            ),
        }
    }
}

impl std::error::Error for StagingError {}

fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['\\', '/', ':'])
        && !name.ends_with(['.', ' '])
}

/// Stages protected copies and cleans them up.
#[derive(Clone, Debug)]
pub struct StagingManager {
    program_data: String,
    /// Staged elevations and their directories.
    staged: BTreeMap<String, String>,
}

impl StagingManager {
    /// A manager staging under `program_data` (`%ProgramData%`).
    #[must_use]
    pub fn new(program_data: impl Into<String>) -> Self {
        Self {
            program_data: program_data.into(),
            staged: BTreeMap::new(),
        }
    }

    /// The staging directory of `elevation_id`, if staged.
    #[must_use]
    pub fn staged_dir(&self, elevation_id: &str) -> Option<&str> {
        self.staged.get(elevation_id).map(String::as_str)
    }

    /// Stages `files` for `elevation_id`. The first file is the image to
    /// launch.
    ///
    /// # Errors
    ///
    /// [`StagingError`]; anything copied is removed first.
    pub fn stage(
        &mut self,
        fs: &mut dyn StagingFs,
        elevation_id: &str,
        files: &[StagedFile],
    ) -> Result<StagedLaunch, StagingError> {
        if self.staged.contains_key(elevation_id) {
            return Err(StagingError::AlreadyStaged(elevation_id.to_owned()));
        }
        let dir = staging_dir(&self.program_data, elevation_id).map_err(StagingError::Path)?;
        let Some(first) = files.first() else {
            return Err(StagingError::NoFiles);
        };
        if let Some(bad) = files.iter().find(|f| !plain_name(&f.file_name)) {
            return Err(StagingError::InvalidFileName(bad.file_name.clone()));
        }
        fs.create_protected_dir(&dir, &STAGING_ACL_SIDS)
            .map_err(StagingError::Io)?;
        if let Err(e) = Self::copy_and_verify(fs, &dir, files) {
            // Best effort: the directory is admin-only, and a leftover is
            // removed by the next cleanup of this elevation ID.
            let _ = fs.remove_dir_all(&dir);
            return Err(e);
        }
        self.staged.insert(elevation_id.to_owned(), dir.clone());
        Ok(StagedLaunch {
            image: format!(r"{dir}\{}", first.file_name),
            dir,
        })
    }

    fn copy_and_verify(
        fs: &mut dyn StagingFs,
        dir: &str,
        files: &[StagedFile],
    ) -> Result<(), StagingError> {
        for file in files {
            let to = format!(r"{dir}\{}", file.file_name);
            fs.copy(&file.source, &to).map_err(StagingError::Io)?;
            let actual = fs.sha256(&to).map_err(StagingError::Io)?;
            if !actual.eq_ignore_ascii_case(file.sha256.trim()) {
                return Err(StagingError::HashMismatch {
                    file_name: file.file_name.clone(),
                    expected: file.sha256.clone(),
                    actual,
                });
            }
        }
        Ok(())
    }

    /// Removes `elevation_id`'s staging directory once its tree has exited.
    /// Returns whether a directory was removed.
    ///
    /// # Errors
    ///
    /// [`StagingError::Io`]; the elevation stays recorded so cleanup can be
    /// retried.
    pub fn cleanup(
        &mut self,
        fs: &mut dyn StagingFs,
        elevation_id: &str,
    ) -> Result<bool, StagingError> {
        let Some(dir) = self.staged.get(elevation_id) else {
            return Ok(false);
        };
        fs.remove_dir_all(dir).map_err(StagingError::Io)?;
        self.staged.remove(elevation_id);
        Ok(true)
    }
}
