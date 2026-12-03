//! Offline folder capture from a signed inventory (#72). The archive is read
//! locally. Only files under the operator's selected folder become members.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs::File;
use std::io::{Read as _, Write};
use std::path::{Path, PathBuf};

use palisade_core::{path::normalize, upcase::fold};
use palisade_fileid::archive::{
    CrawlBudget, CrawlError, CrawlLimits, CrawlOutput, CrawlWarning, crawl_archive,
};
use palisade_fileid::authenticode::{RevocationSet, TrustConfig, ValidityPolicy};
use palisade_fileid::hash::{AlgorithmSet, HashOptions};
use palisade_fileid::identity::{
    self, IdentityContext, ProtectedList, Tiers, identify, identify_bytes,
};
use palisade_proto::comms::repo::IdentityContent;
use palisade_proto::discovery::{Limits, scan};
use palisade_proto::events::{HostId, Sha256Hex, Timestamp};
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
pub(super) enum Root {
    Windows(String),
    Posix(String),
}

impl Root {
    pub(super) fn parse(raw: &str) -> Result<Self> {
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

    pub(super) fn relative(&self, path: &str) -> Result<Option<String>> {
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

pub(super) fn scan_folder(
    path: &Path,
    pin: Sha256Hex,
    root_path: &str,
    flat: bool,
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
        if flat && path.contains('\\') {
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
            root: Some(root_path.to_owned()),
            captured_at: scan.scanned_at,
            files,
        },
    ))
}

impl FolderArgs {
    pub(crate) fn run(&self, mut out: impl Write) -> Result<()> {
        let name = model::check_name(&self.name)?;
        let root = Root::parse(&self.root)?;
        let (device, now) = scan_folder(
            &self.scan,
            self.key_sha256,
            &self.root,
            self.flat,
            &root,
            &name,
        )?;
        let changes = if let Some((path, pin)) = self.before.as_deref().zip(self.before_key_sha256)
        {
            let (previous_device, before) =
                scan_folder(path, pin, &self.root, self.flat, &root, &name)?;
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

/// Outcome of capturing a local folder or share with optional archive
/// `deep_crawl` (#72).
#[derive(Clone, Debug)]
pub struct LocalFolderCapture {
    /// Produced `palisade.capture.v1` capture file.
    pub capture: CaptureFile,
    /// Total bytes extracted from nested archives during `deep_crawl`.
    pub extracted_bytes: u64,
    /// Non-fatal archive crawl warnings (for example encrypted members).
    pub warnings: Vec<CrawlWarning>,
}

/// Scans a local folder or share `root_dir` into a `palisade.capture.v1`
/// [`CaptureFile`] (`CaptureKind::Folder`), optionally crawling nested
/// ZIP/MSI/CAB/ISO/WIM archives up to `crawl_limits` (default 2 GiB total
/// extracted bytes).
///
/// # Errors
///
/// Returns an error if `name` is invalid, `root_dir` cannot be read, an
/// archive exceeds `crawl_limits` (such as a zip bomb), or no executable files
/// are found.
pub fn capture_local_folder(
    root_dir: &Path,
    name: &str,
    flat: bool,
    deep_crawl: bool,
    crawl_limits: CrawlLimits,
    captured_at: Timestamp,
) -> std::result::Result<LocalFolderCapture, String> {
    let checked_name = model::check_name(name)?;
    let mut disk_files = Vec::new();
    collect_local_files(root_dir, 0, flat, &mut disk_files)?;
    disk_files.sort();

    let trust = TrustConfig::default();
    let revocation = RevocationSet::default();
    let validity = ValidityPolicy::default();
    let protected = ProtectedList::defaults();
    let ctx = IdentityContext {
        code_trust: &trust,
        tsa_trust: &trust,
        catalogs: None,
        revocation: &revocation,
        validity: &validity,
        now: captured_at.unix_micros().div_euclid(1_000_000),
        clock_floor: None,
        protected: &protected,
        known_folders: None,
        flat_algorithms: AlgorithmSet::DEFAULT,
        hash_options: HashOptions::default(),
        max_in_memory: identity::MAX_IN_MEMORY,
        content_rules: None,
        admin_sids: None,
    };

    let mut budget = CrawlBudget::new(crawl_limits);
    let mut warnings = Vec::new();
    let mut captured = Vec::new();
    let mut seen_paths = BTreeSet::new();

    let mut push_identity =
        |rel_path: String, record: serde_json::Value| -> std::result::Result<(), String> {
            let Ok(content) = IdentityContent::from_record(record) else {
                return Ok(());
            };
            let Some(sha256) = content.sha256() else {
                return Ok(());
            };
            let facts = FileFacts::from_content(&content);
            if facts.empty || !facts.kind.is_some_and(|k| k != FileKind::Other) {
                return Ok(());
            }
            if !seen_paths.insert(rel_path.to_lowercase()) {
                return Ok(());
            }
            if captured.len() >= MAX_CAPTURE_FILES {
                return Err(format!(
                    "capture exceeds {MAX_CAPTURE_FILES} executable files"
                ));
            }
            captured.push(CapturedFile {
                sha256,
                path: rel_path,
                identity: content,
                written: false,
            });
            Ok(())
        };

    for path in &disk_files {
        let rel = path
            .strip_prefix(root_dir)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('/', "\\");
        if let Ok(id) = identify(path, Tiers::ALL, &ctx)
            && let Ok(val) = serde_json::to_value(&id)
        {
            push_identity(rel.clone(), val)?;
        }
        if deep_crawl
            && let Ok(meta) = std::fs::metadata(path)
            && meta.len() <= crawl_limits.max_entry_bytes
            && let Ok(bytes) = std::fs::read(path)
        {
            let mut crawl_out = CrawlOutput::default();
            match crawl_archive(&rel, &bytes, &mut budget, &mut crawl_out) {
                Ok(()) => {
                    warnings.extend(crawl_out.warnings);
                    for entry in crawl_out.entries {
                        let leaf_name = entry
                            .virtual_path
                            .rsplit(['\\', '/', '!'])
                            .next()
                            .unwrap_or(&entry.virtual_path);
                        let id = identify_bytes(&entry.bytes, Some(leaf_name), Tiers::ALL, &ctx);
                        if let Ok(val) = serde_json::to_value(&id) {
                            push_identity(entry.virtual_path, val)?;
                        }
                    }
                }
                Err(
                    e @ (CrawlError::BudgetExceeded { .. }
                    | CrawlError::MaxDepthExceeded { .. }
                    | CrawlError::TooManyEntries { .. }),
                ) => {
                    return Err(e.to_string());
                }
                Err(e) => {
                    warnings.push(CrawlWarning {
                        path: rel,
                        reason: e.to_string(),
                    });
                }
            }
        }
    }

    let capture = CaptureFile {
        schema: CAPTURE_SCHEMA.to_owned(),
        kind: CaptureKind::Folder,
        name: checked_name,
        captured_at,
        root: Some(root_dir.to_string_lossy().into_owned()),
        files: captured,
    };
    capture.check().map_err(|e| e.to_string())?;
    Ok(LocalFolderCapture {
        capture,
        extracted_bytes: budget.extracted_bytes(),
        warnings,
    })
}

fn collect_local_files(
    dir: &Path,
    depth: usize,
    flat: bool,
    out: &mut Vec<PathBuf>,
) -> std::result::Result<(), String> {
    if depth > 64 {
        return Ok(());
    }
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("cannot inspect {}: {e}", dir.display()))?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_file() {
        out.push(dir.to_path_buf());
        return Ok(());
    }
    if meta.is_dir() {
        let mut children: Vec<PathBuf> = std::fs::read_dir(dir)
            .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
            .filter_map(std::result::Result::ok)
            .map(|e| e.path())
            .collect();
        children.sort();
        for child in children {
            let Ok(cmeta) = std::fs::symlink_metadata(&child) else {
                continue;
            };
            if cmeta.file_type().is_symlink() {
                continue;
            }
            if cmeta.is_file() {
                out.push(child);
            } else if cmeta.is_dir() && !flat {
                collect_local_files(&child, depth + 1, flat, out)?;
            }
        }
    }
    Ok(())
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

    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = 0u32.wrapping_sub(crc & 1);
                crc = (crc >> 1) ^ (0xedb8_8320 & mask);
            }
        }
        !crc
    }

    fn make_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in entries {
            let offset = u32::try_from(out.len()).unwrap();
            let name_bytes = name.as_bytes();
            let nlen = u16::try_from(name_bytes.len()).unwrap();
            let dlen = u32::try_from(data.len()).unwrap();
            let crc = crc32(data);
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&dlen.to_le_bytes());
            out.extend_from_slice(&dlen.to_le_bytes());
            out.extend_from_slice(&nlen.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);

            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&dlen.to_le_bytes());
            central.extend_from_slice(&dlen.to_le_bytes());
            central.extend_from_slice(&nlen.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name_bytes);
        }
        let cd_offset = u32::try_from(out.len()).unwrap();
        let cd_size = u32::try_from(central.len()).unwrap();
        let count = u16::try_from(entries.len()).unwrap();
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn local_folder_deep_crawl_extracts_nested_zip_and_enforces_budget() {
        use palisade_fileid::archive::CrawlLimits;
        use palisade_proto::events::Timestamp;

        let dir =
            std::env::temp_dir().join(format!("palisade-folder-deep-crawl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = b"Write-Host 'hello from nested archive'\n";
        let inner_zip = make_stored_zip(&[("nested/tool.ps1", script)]);
        let outer_zip = make_stored_zip(&[("payload.zip", &inner_zip)]);
        std::fs::write(dir.join("bundle.zip"), &outer_zip).unwrap();
        std::fs::write(dir.join("run.ps1"), b"Write-Host 'top'\n").unwrap();

        let ts = Timestamp::from_unix_micros(1_700_000_000_000_000).unwrap();
        let res = super::capture_local_folder(
            &dir,
            "Bundle App",
            false,
            true,
            CrawlLimits::default(),
            ts,
        )
        .unwrap();
        assert!(res.extracted_bytes >= script.len() as u64);
        assert!(
            res.capture.files.iter().any(|f| f
                .path
                .contains("bundle.zip!payload.zip!nested/tool.ps1")
                || f.path.contains("tool.ps1")),
            "nested script should be extracted: {:?}",
            res.capture
                .files
                .iter()
                .map(|f| &f.path)
                .collect::<Vec<_>>()
        );

        // Tight budget rejects the archive safely.
        let tight = CrawlLimits {
            max_total_bytes: 16,
            ..CrawlLimits::default()
        };
        let err =
            super::capture_local_folder(&dir, "Bundle App", false, true, tight, ts).unwrap_err();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            err.contains("limit") || err.contains("budget") || err.contains("exceeded"),
            "{err}"
        );
    }
}
