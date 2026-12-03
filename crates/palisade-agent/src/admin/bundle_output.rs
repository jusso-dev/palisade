//! Size accounting for the files generated in a new, private bundle directory.

use std::fmt::Write as _;
use std::io::{self, Read as _};
use std::path::Path;

use super::Bundle;

pub(super) struct BundleOutput<'a> {
    dir: &'a Path,
    remaining: usize,
    written: Vec<(String, usize)>,
    pub(super) skipped: Vec<String>,
}

impl<'a> BundleOutput<'a> {
    pub(super) fn new(dir: &'a Path, limit: usize) -> Self {
        Self {
            dir,
            remaining: limit,
            written: Vec::new(),
            skipped: Vec::new(),
        }
    }

    pub(super) fn skip_for_limit(&mut self, name: &str) {
        self.skipped
            .push(format!("{name}: omitted for bundle size limit"));
    }

    pub(super) fn read_log(&self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        read_log(path, self.remaining)
    }

    pub(super) fn write(&mut self, name: &str, text: &str) -> Result<(), String> {
        // Redaction and replacement of invalid UTF-8 can increase the byte count.
        if text.len() > self.remaining {
            self.skip_for_limit(name);
            return Ok(());
        }
        let path = self.dir.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
        std::fs::write(&path, text).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        self.remaining -= text.len();
        self.written.push((name.to_owned(), text.len()));
        Ok(())
    }

    fn manifest(&self) -> String {
        let mut text = String::from(
            "Palisade support bundle. Secrets, tokens and keys are removed; the device identity and key are never included.\n\nfiles:\n",
        );
        for (name, _) in &self.written {
            let _ = writeln!(text, "  {name}");
        }
        if !self.skipped.is_empty() {
            text.push_str("\nskipped:\n");
            for reason in &self.skipped {
                let _ = writeln!(text, "  {reason}");
            }
        }
        text
    }

    pub(super) fn finish(mut self) -> Result<Bundle, String> {
        loop {
            let manifest = self.manifest();
            if manifest.len() <= self.remaining {
                self.write("MANIFEST.txt", &manifest)?;
                return Ok(Bundle {
                    files: self.written.into_iter().map(|(name, _)| name).collect(),
                    skipped: self.skipped,
                });
            }
            // Keep core diagnostics and the newest logs first. Make room for
            // the final manifest, including anything omitted later in the run.
            let (name, size) = self
                .written
                .pop()
                .ok_or("bundle size limit is too small for the manifest")?;
            let path = self.dir.join(&name);
            std::fs::remove_file(&path)
                .map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
            self.remaining += size;
            self.skip_for_limit(&name);
        }
    }
}

pub(super) fn read_log(path: &Path, remaining: usize) -> io::Result<Option<Vec<u8>>> {
    let file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a regular log file",
        ));
    }
    let limit = remaining as u64;
    if metadata.len() > limit {
        return Ok(None);
    }
    // Rotation can append more data between metadata() and reading EOF.
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    Ok((bytes.len() <= remaining).then_some(bytes))
}
