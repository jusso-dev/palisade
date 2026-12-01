//! Offline folder capture from a signed inventory (#72). The archive is read
//! locally. Only files under the operator's selected folder become members.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs::File;
use std::io::{Read as _, Write};
use std::path::{Path, PathBuf};

use palisade_core::{path::normalize, upcase::fold};
use palisade_proto::discovery::{Limits, scan};
use palisade_proto::events::{HostId, Sha256Hex};
use serde::Serialize;

use super::capture::{
    CAPTURE_SCHEMA, CaptureFile, CaptureKind, CapturedFile, MAX_CAPTURE_FILES, application, rescan,
    rescan_csv,
};
use super::{Evidence, FileFacts, FileKind, model};

#[derive(Debug, clap::Args)]
pub(crate) struct FolderArgs {
    /// Signed .palscan made with absolute scan paths.
    scan: PathBuf,
    /// Scan key SHA-256 printed by pal for this archive.
    #[arg(long)]
    key_sha256: Sha256Hex,
    /// Absolute application folder as it appeared on the scanning machine.
    #[arg(long)]
    root: String,
    /// Name for the application definition.
    #[arg(long)]
    name: String,
    /// Only capture files directly in the folder.
    #[arg(long)]
    flat: bool,
    /// Previous scan of the same folder and device, for a path-by-path comparison.
    #[arg(long, requires = "before_key_sha256")]
    before: Option<PathBuf>,
    /// Scan key SHA-256 printed by pal for the previous archive.
    #[arg(long, requires = "before")]
    before_key_sha256: Option<Sha256Hex>,
    /// Write just the change list as CSV.
    #[arg(long, requires = "before")]
    csv: bool,
}

type Result<T> = std::result::Result<T, Box<dyn Error>>;

// Interpret paths on the scanner, independent of the server's operating system.
enum Root {
    Windows(String),
    Posix(String),
}

impl Root {
    fn parse(raw: &str) -> Result<Self> {
        if raw.starts_with('/') && !raw.starts_with("//") {
            if raw.split('/').any(|p| matches!(p, "." | "..")) {
                return Err("use an absolute folder without dot components".into());
            }
            return Ok(Self::Posix(format!("{}/", raw.trim_end_matches('/'))));
        }
        let path = normalize(raw);
        let missing_share = path
            .root()
            .strip_prefix(r"\\")
            .is_some_and(|unc| !unc.contains('\\'));
        if !path.is_resolved() || path.stream().is_some() || missing_share {
            return Err("use an absolute folder or UNC share path".into());
        }
        Ok(Self::Windows(
            path.as_str().trim_end_matches('\\').to_owned(),
        ))
    }

    fn relative(&self, path: &str) -> Result<Option<String>> {
        match self {
            Self::Windows(root) => {
                if path.starts_with('/') && !path.starts_with("//") {
                    return Err("expected absolute Windows scan paths".into());
                }
                let path = normalize(path);
                if !path.is_resolved() {
                    return Err("expected absolute drive or UNC scan paths".into());
                }
                // Compare components, not byte offsets: Windows case folding need
                // not preserve the UTF-8 byte length.
                let mut parts = path.as_str().split('\\');
                for part in root.split('\\') {
                    if !parts.next().is_some_and(|p| fold(p) == fold(part)) {
                        return Ok(None);
                    }
                }
                let relative = parts.collect::<Vec<_>>().join("\\");
                Ok((!relative.is_empty()).then_some(relative))
            }
            Self::Posix(prefix) => {
                if !path.starts_with('/') {
                    return Err("expected absolute POSIX scan paths".into());
                }
                let Some(relative) = path.strip_prefix(prefix) else {
                    return Ok(None);
                };
                if relative.contains('\\')
                    || relative.split('/').any(|p| matches!(p, "." | ".." | ""))
                {
                    return Err("scan path cannot be represented as a relative capture path".into());
                }
                Ok(Some(relative.replace('/', "\\")))
            }
        }
    }
}

#[derive(Serialize)]
struct Report<'a> {
    device: String,
    application: Option<model::Application>,
    capture: Option<&'a CaptureFile>,
    duplicates: Vec<(Sha256Hex, Vec<String>)>,
    changes: Option<Vec<super::capture::RescanLine>>,
}

impl FolderArgs {
    fn capture(
        &self,
        path: &Path,
        pin: Sha256Hex,
        root: &Root,
        name: &str,
    ) -> Result<(String, CaptureFile)> {
        let limits = Limits::DEFAULT;
        let file = File::open(path)?;
        let mut bytes = Vec::new();
        file.take(limits.max_bytes as u64 + 1)
            .read_to_end(&mut bytes)?;
        let scan = scan::import_with_key(&bytes, limits, Some(pin))?;
        if scan.partial || scan.outcome.truncated || scan.outcome.rejected_total != 0 {
            return Err("capture needs a complete scan without rejected entries".into());
        }
        let mut files = Vec::new();
        let mut paths = BTreeSet::new();
        for item in scan.outcome.items {
            let path = item.path.ok_or("missing scan path")?;
            let Some(path) = root.relative(&path)? else {
                continue;
            };
            if self.flat && path.contains('\\') {
                continue;
            }
            let identity = item
                .identity
                .ok_or("capture needs full identities; repeat pal scan without --no-identity")?;
            let facts = FileFacts::from_content(&identity);
            let kind = facts.kind.ok_or("file identity has no computed kind")?;
            if facts.empty || kind == FileKind::Other {
                continue;
            }
            if !paths.insert(path.to_lowercase()) {
                return Err(format!("ambiguous repeated capture path {path:?}").into());
            }
            if files.len() == MAX_CAPTURE_FILES {
                return Err(format!("capture exceeds {MAX_CAPTURE_FILES} executable files").into());
            }
            files.push(CapturedFile {
                sha256: item.sha256.ok_or("missing scan hash")?,
                path,
                identity,
                written: false,
            });
        }
        Ok((
            scan.device.name,
            CaptureFile {
                schema: CAPTURE_SCHEMA.into(),
                kind: CaptureKind::Folder,
                name: name.into(),
                root: Some(self.root.clone()),
                captured_at: scan.scanned_at,
                files,
            },
        ))
    }

    pub(crate) fn run(&self, mut out: impl Write) -> Result<()> {
        let name = model::check_name(&self.name)?;
        let root = Root::parse(&self.root)?;
        let (device, now) = self.capture(&self.scan, self.key_sha256, &root, &name)?;
        let changes = if let Some((path, pin)) = self.before.as_deref().zip(self.before_key_sha256)
        {
            let (previous_device, before) = self.capture(path, pin, &root, &name)?;
            if !previous_device.eq_ignore_ascii_case(&device)
                || before.captured_at > now.captured_at
            {
                return Err("comparison needs an earlier scan of the same device".into());
            }
            if before.files.is_empty() && now.files.is_empty() {
                return Err("neither scan contains executable files in this folder".into());
            }
            let changes = rescan(&before, &now);
            if self.csv {
                out.write_all(rescan_csv(&changes).as_bytes())?;
                return Ok(());
            }
            Some(changes)
        } else {
            None
        };

        // A fully removed application still has a change report, but there
        // is no new definition (capture.v1 requires at least one member).
        let app = if now.files.is_empty() && changes.is_some() {
            None
        } else {
            now.check()?;
            let new_id = || {
                crate::discovery::routes::new_id(now.captured_at)
                    .ok_or("could not generate capture ID")
            };
            let mut evidence = Evidence::default();
            now.add_to(&mut evidence, HostId(new_id()?));
            let mut app = application(&now, new_id()?, &evidence)?;
            // Folder captures have an explicit location. Member paths in
            // capture.v1 are relative to it, including duplicate locations.
            app.install_locations = vec![self.root.clone()];
            Some(app)
        };
        let report = Report {
            device,
            capture: app.as_ref().map(|_| &now),
            application: app,
            duplicates: now.duplicates(),
            changes,
        };
        serde_json::to_writer_pretty(&mut out, &report)?;
        writeln!(out)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::Root;

    #[test]
    fn windows_folder_boundaries_work_on_every_server_os() {
        for (root, file) in [
            (r"C:\Apps\Billing\", r"\\?\C:\apps\BILLING\lib\Rates.dll"),
            (
                r"\\host\share\Billing",
                r"\\?\UNC\HOST\Share\Billing\lib\Rates.dll",
            ),
            (r"C:\", r"C:\lib\Rates.dll"),
        ] {
            let scope = Root::parse(root).unwrap();
            assert_eq!(
                scope.relative(file).unwrap().as_deref(),
                Some(r"lib\Rates.dll")
            );
        }
        let scope = Root::parse(r"C:\Apps\Billing").unwrap();
        for other in [
            r"C:\Apps\BillingHelper\file.exe",
            r"C:\Apps\Billing\..\Other\file.exe",
            r"D:\Apps\Billing\file.exe",
        ] {
            assert_eq!(scope.relative(other).unwrap(), None);
        }
        assert!(Root::parse("C:Billing").is_err());
        assert!(Root::parse(r"\\server").is_err());
        assert!(scope.relative(r"folder\file.exe").is_err());
    }

    #[test]
    fn posix_folder_boundaries_preserve_case() {
        let scope = Root::parse("/Apps/Billing").unwrap();
        assert_eq!(scope.relative("/Apps/billing/file.exe").unwrap(), None);
        assert_eq!(
            scope.relative("/Apps/BillingHelper/file.exe").unwrap(),
            None
        );
        assert!(scope.relative("/Apps/Billing/../Other/file.exe").is_err());
    }
}
