//! Running-process module enumeration on Windows (#72).
//!
//! Used by `pal capture process <pid>` on Windows to snapshot a process's
//! executable image and every loaded module without placing `unsafe` code in
//! `palisade-cli` (ADR 0011).

#![forbid(unsafe_code)]

use std::io;

use super::sys;

/// The image and loaded module paths of one running Windows process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessModules {
    /// Process ID queried.
    pub pid: u32,
    /// Full path of the process's main executable image.
    pub image_path: String,
    /// Full paths of all loaded modules reported by the OS.
    pub modules: Vec<String>,
}

/// Queries the executable image and loaded modules of Windows process `pid`.
///
/// # Errors
///
/// Returns an [`io::Error`] if the process does not exist or access is denied.
pub fn enumerate_modules(pid: u32) -> io::Result<ProcessModules> {
    let (image_path, modules) = sys::process_module_paths(pid)?;
    Ok(ProcessModules {
        pid,
        image_path,
        modules,
    })
}
