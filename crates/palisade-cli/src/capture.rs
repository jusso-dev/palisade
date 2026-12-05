//! `pal capture`: running-process and folder/share application capture (#72).
//!
//! Produces a `palisade.capture.v1` JSON document that `palisade-server`
//! imports via `POST /dev/v1/apps/captures` (or `POST /api/v1/apps/captures`)
//! to create a pinned application or rescan an existing captured application
//! after patching.
//!
//! - `pal capture process <PID>`: snapshots a running process image and every
//!   module loaded into its address space (Windows via `palisade-fileid`'s
//!   process module enumerator, with a portable [`ProcessModuleReader`] trait
//!   seam for testing).
//! - `pal capture folder <PATH>`: scans a local folder or network share
//!   (recursively by default, or `--flat`), optionally deep-crawling nested
//!   ZIP, MSI, CAB, ISO and WIM archives with `--deep-crawl` under a strict
//!   decompression byte budget (default 2 GiB).

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Subcommand};
use palisade_fileid::archive::{
    CrawlBudget, CrawlError, CrawlLimits, CrawlOutput, DEFAULT_MAX_DEPTH,
    MAX_TOTAL_EXTRACTED_BYTES, crawl_archive,
};
use palisade_fileid::authenticode::{RevocationSet, TrustConfig, ValidityPolicy};
use palisade_fileid::hash::{AlgorithmSet, HashOptions};
use palisade_fileid::identity::{
    self, IdentityContext, ProtectedList, Tiers, identify, identify_bytes,
};
use palisade_proto::comms::repo::IdentityContent;
use palisade_proto::discovery::capture::SignedCapture;
use palisade_proto::pki::{Clock, SystemClock};
use serde_json::{Map, Value, json};

/// Capture file schema identifier (matches `palisade-server`'s `CAPTURE_SCHEMA`).
pub const CAPTURE_SCHEMA: &str = "palisade.capture.v1";

/// Maximum directory recursion depth when scanning a folder.
const MAX_DIR_DEPTH: usize = 64;

/// Maximum files listed in one capture document.
const MAX_CAPTURE_FILES: usize = 50_000;

/// Subcommands under `pal capture`.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Snapshot a running process and every module loaded into it into a
    /// `palisade.capture.v1` capture file.
    Process(ProcessCaptureArgs),
    /// Scan a local folder or network share into a `palisade.capture.v1`
    /// capture file, optionally extracting nested archives with `--deep-crawl`.
    Folder(FolderCaptureArgs),
}

/// Arguments for `pal capture process`.
#[derive(Debug, Args)]
pub struct ProcessCaptureArgs {
    /// Decimal process ID (PID) of the running process to snapshot.
    #[arg(value_name = "PID")]
    pub pid: u32,
    /// Application name recorded in the capture file (defaults to the image name).
    #[arg(long)]
    pub name: Option<String>,
    /// Write the capture JSON to this file instead of standard output.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Wrap the capture in a signed `palisade.signed-capture.v1` envelope with
    /// an ephemeral Ed25519 key and print its SPKI SHA-256 pin to stderr.
    #[arg(long)]
    pub sign: bool,
}

/// Arguments for `pal capture folder`.
#[derive(Debug, Args)]
pub struct FolderCaptureArgs {
    /// Local directory or network share to scan (symbolic links are skipped).
    #[arg(value_name = "PATH")]
    pub path: PathBuf,
    /// Application name recorded in the capture file (defaults to the folder name).
    #[arg(long)]
    pub name: Option<String>,
    /// Write the capture JSON to this file instead of standard output.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Wrap the capture in a signed `palisade.signed-capture.v1` envelope with
    /// an ephemeral Ed25519 key and print its SPKI SHA-256 pin to stderr.
    #[arg(long)]
    pub sign: bool,
    /// Scan only files directly in PATH without descending into subdirectories.
    #[arg(long)]
    pub flat: bool,
    /// Extract and identify executables inside nested ZIP, MSI, CAB, ISO and WIM archives.
    #[arg(long)]
    pub deep_crawl: bool,
    /// Maximum total extracted bytes across all archives during `--deep-crawl` (default 2 GiB).
    #[arg(long, default_value_t = MAX_TOTAL_EXTRACTED_BYTES)]
    pub max_extract_bytes: u64,
    /// Maximum archive nesting depth during `--deep-crawl`.
    #[arg(long, default_value_t = DEFAULT_MAX_DEPTH)]
    pub max_depth: usize,
}

/// Snapshot of a running process's executable image and loaded modules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessSnapshot {
    /// Full path to the process's main executable image.
    pub image_path: String,
    /// Full paths to loaded modules (DLLs and image mappings) in the process.
    pub module_paths: Vec<String>,
}

/// Seam for enumerating a running process's loaded modules.
pub trait ProcessModuleReader {
    /// Returns the main executable image and all loaded module paths for `pid`.
    ///
    /// # Errors
    ///
    /// Returns a human-readable error if the process cannot be opened or
    /// queried, or if process module enumeration is unsupported on this OS.
    fn snapshot(&self, pid: u32) -> Result<ProcessSnapshot, String>;
}

/// OS-backed [`ProcessModuleReader`].
#[derive(Debug, Default)]
pub struct SystemProcessReader;

impl ProcessModuleReader for SystemProcessReader {
    #[cfg(windows)]
    fn snapshot(&self, pid: u32) -> Result<ProcessSnapshot, String> {
        let mods = palisade_fileid::win::process::enumerate_modules(pid)
            .map_err(|err| format!("failed to enumerate modules for PID {pid}: {err}"))?;
        Ok(ProcessSnapshot {
            image_path: mods.image_path,
            module_paths: mods.modules,
        })
    }

    #[cfg(not(windows))]
    fn snapshot(&self, pid: u32) -> Result<ProcessSnapshot, String> {
        Err(format!(
            "cannot snapshot PID {pid}: running process capture (`pal capture process`) requires Windows"
        ))
    }
}

/// Executes `pal capture`.
pub fn run(command: Command) -> ExitCode {
    let clock = SystemClock;
    match command {
        Command::Process(args) => {
            let reader = SystemProcessReader;
            match capture_process_to_json(&args, &reader, &clock)
                .and_then(|json| maybe_sign_output(args.sign, json))
                .and_then(|json| write_output(args.out.as_deref(), &json))
            {
                Ok(()) => ExitCode::SUCCESS,
                Err(msg) => {
                    eprintln!("pal capture process: {msg}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Folder(args) => {
            match capture_folder_to_json(&args, &clock)
                .and_then(|json| maybe_sign_output(args.sign, json))
                .and_then(|json| write_output(args.out.as_deref(), &json))
            {
                Ok(()) => ExitCode::SUCCESS,
                Err(msg) => {
                    eprintln!("pal capture folder: {msg}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

fn maybe_sign_output(sign: bool, payload: Vec<u8>) -> Result<Vec<u8>, String> {
    if !sign {
        return Ok(payload);
    }
    let text =
        String::from_utf8(payload).map_err(|e| format!("capture JSON is not valid UTF-8: {e}"))?;
    let signed = SignedCapture::sign_ephemeral(text)?;
    eprintln!("capture_key_sha256: {}", signed.key_sha256);
    serde_json::to_vec_pretty(&signed).map_err(|e| format!("cannot encode signed capture: {e}"))
}

fn write_output(out: Option<&Path>, bytes: &[u8]) -> Result<(), String> {
    if let Some(path) = out {
        fs::write(path, bytes).map_err(|err| format!("cannot write {}: {err}", path.display()))?;
        return Ok(());
    }
    let mut stdout = io::stdout().lock();
    if let Err(err) = stdout
        .write_all(bytes)
        .and_then(|()| stdout.write_all(b"\n"))
        .and_then(|()| stdout.flush())
        && err.kind() != io::ErrorKind::BrokenPipe
    {
        return Err(format!("write failed: {err}"));
    }
    Ok(())
}

/// Captures a running process and its loaded modules into `palisade.capture.v1` JSON.
///
/// # Errors
///
/// Returns an error if the process cannot be snapshotted, the name is empty,
/// or no loaded image/module could be identified on disk.
pub fn capture_process_to_json(
    args: &ProcessCaptureArgs,
    reader: &dyn ProcessModuleReader,
    clock: &dyn Clock,
) -> Result<Vec<u8>, String> {
    let snapshot = reader.snapshot(args.pid)?;
    let captured_at = clock.now();
    let now_secs = captured_at.unix_micros().div_euclid(1_000_000);

    let name = resolve_name(
        args.name.as_deref(),
        Path::new(&snapshot.image_path),
        || format!("process-{}", args.pid),
    )?;
    let root = Path::new(&snapshot.image_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_string_lossy().into_owned());

    let mut ordered_paths = Vec::with_capacity(1 + snapshot.module_paths.len());
    let mut seen = BTreeSet::new();
    for raw in std::iter::once(&snapshot.image_path).chain(snapshot.module_paths.iter()) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_lowercase()) {
            ordered_paths.push(trimmed.to_owned());
        }
    }

    let trust = TrustConfig::default();
    let revocation = RevocationSet::default();
    let validity = ValidityPolicy::default();
    let protected = ProtectedList::defaults();
    let ctx = make_identity_context(&trust, &revocation, &validity, &protected, now_secs);

    let mut files = Vec::new();
    for raw_path in ordered_paths {
        let path = Path::new(&raw_path);
        let Ok(id) = identify(path, Tiers::ALL, &ctx) else {
            continue;
        };
        let Ok(record) = serde_json::to_value(&id) else {
            continue;
        };
        let Ok(content) = IdentityContent::from_record(record) else {
            continue;
        };
        let Some(sha256) = content.sha256() else {
            continue;
        };
        if files.len() >= MAX_CAPTURE_FILES {
            return Err(format!(
                "process capture exceeds {MAX_CAPTURE_FILES} modules"
            ));
        }
        files.push(json!({
            "sha256": sha256.to_string(),
            "path": raw_path,
            "identity": content,
            "written": false,
        }));
    }

    if files.is_empty() {
        return Err(format!(
            "no readable executable or module files were identified for PID {}",
            args.pid
        ));
    }

    let mut doc = Map::new();
    doc.insert(
        "schema".to_owned(),
        Value::String(CAPTURE_SCHEMA.to_owned()),
    );
    doc.insert("kind".to_owned(), Value::String("process".to_owned()));
    doc.insert("name".to_owned(), Value::String(name));
    doc.insert(
        "captured_at".to_owned(),
        Value::String(captured_at.to_string()),
    );
    if let Some(root) = root {
        doc.insert("root".to_owned(), Value::String(root));
    }
    doc.insert("files".to_owned(), Value::Array(files));

    serde_json::to_vec_pretty(&Value::Object(doc))
        .map_err(|err| format!("failed to serialise capture JSON: {err}"))
}

/// Captures a local folder or share into `palisade.capture.v1` JSON.
///
/// # Errors
///
/// Returns an error if the directory cannot be read, an archive exceeds
/// extraction safety limits during `--deep-crawl`, or no executable files
/// were found.
pub fn capture_folder_to_json(
    args: &FolderCaptureArgs,
    clock: &dyn Clock,
) -> Result<Vec<u8>, String> {
    let captured_at = clock.now();
    let now_secs = captured_at.unix_micros().div_euclid(1_000_000);
    let name = resolve_name(args.name.as_deref(), &args.path, || {
        "captured-folder".to_owned()
    })?;

    let mut disk_files = Vec::new();
    collect_files(&args.path, 0, args.flat, &mut disk_files)?;
    disk_files.sort();

    let trust = TrustConfig::default();
    let revocation = RevocationSet::default();
    let validity = ValidityPolicy::default();
    let protected = ProtectedList::defaults();
    let ctx = make_identity_context(&trust, &revocation, &validity, &protected, now_secs);

    let limits = CrawlLimits {
        max_total_bytes: args.max_extract_bytes,
        max_depth: args.max_depth,
        ..CrawlLimits::default()
    };
    let mut budget = CrawlBudget::new(limits);

    let mut files = Vec::new();
    let mut seen_paths = BTreeSet::new();
    let mut push_record = |rel_path: String, record: Value| -> Result<(), String> {
        let Ok(content) = IdentityContent::from_record(record) else {
            return Ok(());
        };
        let Some(sha256) = content.sha256() else {
            return Ok(());
        };
        if !is_executable_content(&content) {
            return Ok(());
        }
        if !seen_paths.insert(rel_path.to_lowercase()) {
            return Ok(());
        }
        if files.len() >= MAX_CAPTURE_FILES {
            return Err(format!(
                "folder capture exceeds {MAX_CAPTURE_FILES} executable files"
            ));
        }
        files.push(json!({
            "sha256": sha256.to_string(),
            "path": rel_path,
            "identity": content,
            "written": false,
        }));
        Ok(())
    };

    for file_path in &disk_files {
        let rel = file_path
            .strip_prefix(&args.path)
            .unwrap_or(file_path)
            .to_string_lossy()
            .replace('/', "\\");
        if let Ok(id) = identify(file_path, Tiers::ALL, &ctx)
            && let Ok(record) = serde_json::to_value(&id)
        {
            push_record(rel.clone(), record)?;
        }
        if args.deep_crawl
            && let Ok(meta) = fs::metadata(file_path)
            && meta.len() <= limits.max_entry_bytes
            && let Ok(bytes) = fs::read(file_path)
        {
            let mut crawl_out = CrawlOutput::default();
            match crawl_archive(&rel, &bytes, &mut budget, &mut crawl_out) {
                Ok(()) => {
                    for entry in crawl_out.entries {
                        let leaf = entry
                            .virtual_path
                            .rsplit(['\\', '/', '!'])
                            .next()
                            .unwrap_or(&entry.virtual_path);
                        let id = identify_bytes(&entry.bytes, Some(leaf), Tiers::ALL, &ctx);
                        if let Ok(record) = serde_json::to_value(&id) {
                            push_record(entry.virtual_path, record)?;
                        }
                    }
                }
                Err(
                    err @ (CrawlError::BudgetExceeded { .. }
                    | CrawlError::MaxDepthExceeded { .. }
                    | CrawlError::TooManyEntries { .. }),
                ) => {
                    return Err(err.to_string());
                }
                Err(err) => {
                    eprintln!("pal capture folder: warning: {rel}: {err}");
                }
            }
        }
    }

    if files.is_empty() {
        return Err(format!(
            "no executable, script, installer or package files found under {}",
            args.path.display()
        ));
    }

    let mut doc = Map::new();
    doc.insert(
        "schema".to_owned(),
        Value::String(CAPTURE_SCHEMA.to_owned()),
    );
    doc.insert("kind".to_owned(), Value::String("folder".to_owned()));
    doc.insert("name".to_owned(), Value::String(name));
    doc.insert(
        "captured_at".to_owned(),
        Value::String(captured_at.to_string()),
    );
    doc.insert(
        "root".to_owned(),
        Value::String(args.path.to_string_lossy().into_owned()),
    );
    doc.insert("files".to_owned(), Value::Array(files));

    serde_json::to_vec_pretty(&Value::Object(doc))
        .map_err(|err| format!("failed to serialise capture JSON: {err}"))
}

fn make_identity_context<'a>(
    trust: &'a TrustConfig,
    revocation: &'a RevocationSet,
    validity: &'a ValidityPolicy,
    protected: &'a ProtectedList,
    now_secs: i64,
) -> IdentityContext<'a> {
    IdentityContext {
        code_trust: trust,
        tsa_trust: trust,
        catalogs: None,
        revocation,
        validity,
        now: now_secs,
        clock_floor: None,
        protected,
        known_folders: None,
        flat_algorithms: AlgorithmSet::DEFAULT,
        hash_options: HashOptions::default(),
        max_in_memory: identity::MAX_IN_MEMORY,
        content_rules: None,
        admin_sids: None,
    }
}

fn resolve_name(
    explicit: Option<&str>,
    fallback_path: &Path,
    default_fn: impl FnOnce() -> String,
) -> Result<String, String> {
    let raw = explicit
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            fallback_path
                .file_stem()
                .or_else(|| fallback_path.file_name())
                .map(|s| s.to_string_lossy().trim().to_owned())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(default_fn);
    if raw.is_empty() || raw.len() > 200 || raw.chars().any(char::is_control) {
        return Err(format!("invalid capture application name: {raw:?}"));
    }
    Ok(raw)
}

fn is_executable_content(content: &IdentityContent) -> bool {
    let map = content.as_map();
    let size = map
        .get("size")
        .filter(|s| s.get("status").and_then(Value::as_str) == Some("computed"))
        .and_then(|s| s.get("value"))
        .and_then(Value::as_u64);
    if size == Some(0) {
        return false;
    }
    let kind = map
        .get("kind")
        .filter(|k| k.get("status").and_then(Value::as_str) == Some("computed"))
        .and_then(|k| k.get("value"))
        .and_then(Value::as_object);
    let Some(kind) = kind else {
        return false;
    };
    let content_kind = kind.get("content_kind").and_then(Value::as_str);
    let sub_kind = kind.get("pe_sub_kind").and_then(Value::as_str);
    matches!(
        (content_kind, sub_kind),
        (
            Some("pe"),
            Some("exe" | "scr" | "dll" | "ocx" | "cpl" | "resource_only" | "driver")
        ) | (Some("script"), _)
            | (Some("msi" | "msp" | "mst" | "msm"), _)
            | (Some("msix" | "appx" | "msix_bundle" | "appx_bundle"), _)
    )
}

fn collect_files(
    dir: &Path,
    depth: usize,
    flat: bool,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    if depth > MAX_DIR_DEPTH {
        return Ok(());
    }
    let meta =
        fs::symlink_metadata(dir).map_err(|err| format!("cannot stat {}: {err}", dir.display()))?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_file() {
        out.push(dir.to_path_buf());
        return Ok(());
    }
    if meta.is_dir() {
        let mut children: Vec<PathBuf> = fs::read_dir(dir)
            .map_err(|err| format!("cannot read {}: {err}", dir.display()))?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .collect();
        children.sort();
        for child in children {
            let Ok(cmeta) = fs::symlink_metadata(&child) else {
                continue;
            };
            if cmeta.file_type().is_symlink() {
                continue;
            }
            if cmeta.is_file() {
                out.push(child);
            } else if cmeta.is_dir() && !flat {
                collect_files(&child, depth + 1, flat, out)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use palisade_proto::events::Timestamp;
    use palisade_proto::pki::FixedClock;

    use super::*;

    struct MockReader {
        snapshot: ProcessSnapshot,
    }

    impl ProcessModuleReader for MockReader {
        fn snapshot(&self, _pid: u32) -> Result<ProcessSnapshot, String> {
            Ok(self.snapshot.clone())
        }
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
            let nb = name.as_bytes();
            let nlen = u16::try_from(nb.len()).unwrap();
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
            out.extend_from_slice(nb);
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
            central.extend_from_slice(nb);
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
    fn process_capture_emits_palisade_capture_v1_with_deduped_modules() {
        let dir = std::env::temp_dir().join(format!("pal-capture-proc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let main_file = dir.join("app.ps1");
        let helper_file = dir.join("helper.ps1");
        fs::write(&main_file, b"Write-Host 'main'\n").unwrap();
        fs::write(&helper_file, b"Write-Host 'helper'\n").unwrap();

        let reader = MockReader {
            snapshot: ProcessSnapshot {
                image_path: main_file.to_string_lossy().into_owned(),
                module_paths: vec![
                    main_file.to_string_lossy().into_owned(),
                    helper_file.to_string_lossy().into_owned(),
                ],
            },
        };
        let ts = Timestamp::from_unix_micros(1_700_000_000_000_000).unwrap();
        let clock = FixedClock(ts);
        let args = ProcessCaptureArgs {
            pid: 4242,
            name: Some("Payroll Client".to_owned()),
            out: None,
            sign: false,
        };
        let bytes = capture_process_to_json(&args, &reader, &clock).unwrap();
        let _ = fs::remove_dir_all(&dir);

        let doc: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(doc["schema"], CAPTURE_SCHEMA);
        assert_eq!(doc["kind"], "process");
        assert_eq!(doc["name"], "Payroll Client");
        assert_eq!(doc["captured_at"], ts.to_string());
        let files = doc["files"].as_array().unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(files[0]["written"], false);
        assert!(files[0]["sha256"].as_str().unwrap().len() == 64);
        assert_eq!(files[0]["identity"]["schema"], "fileid.v1");
    }

    #[test]
    fn folder_capture_deep_crawl_extracts_nested_zip_and_respects_budget() {
        let dir = std::env::temp_dir().join(format!("pal-capture-folder-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let nested_script = b"Write-Host 'nested payload'\n";
        let inner = make_stored_zip(&[("bin/run.ps1", nested_script)]);
        let outer = make_stored_zip(&[("inner.zip", &inner)]);
        fs::write(dir.join("dist.zip"), &outer).unwrap();
        fs::write(dir.join("readme.txt"), b"not an executable\n").unwrap();
        fs::write(dir.join("launch.ps1"), b"Write-Host 'launch'\n").unwrap();

        let ts = Timestamp::from_unix_micros(1_700_000_000_000_000).unwrap();
        let clock = FixedClock(ts);
        let args = FolderCaptureArgs {
            path: dir.clone(),
            name: Some("Dist Share".to_owned()),
            out: None,
            sign: false,
            flat: false,
            deep_crawl: true,
            max_extract_bytes: MAX_TOTAL_EXTRACTED_BYTES,
            max_depth: DEFAULT_MAX_DEPTH,
        };
        let bytes = capture_folder_to_json(&args, &clock).unwrap();
        let doc: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(doc["schema"], CAPTURE_SCHEMA);
        assert_eq!(doc["kind"], "folder");
        assert_eq!(doc["name"], "Dist Share");
        let paths: Vec<&str> = doc["files"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|f| f["path"].as_str())
            .collect();
        assert!(paths.iter().any(|p| p.contains("launch.ps1")), "{paths:?}");
        assert!(paths.iter().any(|p| p.contains("run.ps1")), "{paths:?}");
        assert!(!paths.iter().any(|p| p.contains("readme.txt")), "{paths:?}");

        let tight = FolderCaptureArgs {
            max_extract_bytes: 8,
            ..args
        };
        let err = capture_folder_to_json(&tight, &clock).unwrap_err();
        let _ = fs::remove_dir_all(&dir);
        assert!(err.contains("budget") || err.contains("exceeded"), "{err}");
    }
}
