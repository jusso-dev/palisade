//! `pal scan`: offline directory inventory scanner emitting
//! inventory JSON or a signed, compressed .palscan archive (#73).
//!
//! Scans one or more local files or directories without following symbolic
//! links, computes file identities with `palisade-fileid`, and writes a
//! `palisade.offline-scan.v1` document that `palisade-server` (and
//! `palisade_proto::discovery::scan::import`) can ingest directly.

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Args;
use palisade_fileid::authenticode::{RevocationSet, TrustConfig, ValidityPolicy};
use palisade_fileid::hash::{AlgorithmSet, HashOptions};
use palisade_fileid::identity::{self, IdentityContext, ProtectedList, Tier, Tiers, identify};
use palisade_proto::comms::repo::IdentityContent;
use palisade_proto::discovery::Limits;
use palisade_proto::discovery::scan::SCAN_SCHEMA;
use palisade_proto::events::Timestamp;
use serde_json::{Map, Value, json};

/// Maximum directory recursion depth.
const MAX_DEPTH: usize = 64;

/// Arguments for `pal scan`.
#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Files or directories to scan recursively (symbolic links are skipped).
    #[arg(required = true)]
    pub paths: Vec<PathBuf>,
    /// Device name recorded in the scan file (defaults to `COMPUTERNAME` / `HOSTNAME`).
    #[arg(long)]
    pub device: Option<String>,
    /// Operating system description recorded in `device.os`.
    #[arg(long)]
    pub os: Option<String>,
    /// Operating system build recorded in `device.os_build`.
    #[arg(long)]
    pub os_build: Option<String>,
    /// CPU architecture recorded in `device.arch` (for example `x64` or `arm64`).
    #[arg(long)]
    pub arch: Option<String>,
    /// Write a signed, compressed archive for .palscan paths, or JSON for other paths.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Stop after scanning this many files (clamped to server import limits).
    #[arg(long, default_value_t = Limits::DEFAULT.max_items)]
    pub max_entries: usize,
    /// Omit embedded `fileid.v1` identity records and emit only `path` and `sha256`.
    #[arg(long)]
    pub no_identity: bool,
}

impl ScanArgs {
    fn signed_output(&self) -> bool {
        self.out
            .as_deref()
            .and_then(Path::extension)
            .is_some_and(|ext| ext.eq_ignore_ascii_case("palscan"))
    }
}

/// Executes `pal scan`.
pub fn run(args: ScanArgs) -> ExitCode {
    match run_inner(&args).and_then(|json| write_scan(&args, &json)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("pal scan: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn write_scan(args: &ScanArgs, json: &[u8]) -> Result<(), String> {
    let Some(path) = args.out.as_ref() else {
        let mut stdout = io::stdout().lock();
        if let Err(err) = stdout
            .write_all(json)
            .and_then(|()| stdout.write_all(b"\n"))
            .and_then(|()| stdout.flush())
            && err.kind() != io::ErrorKind::BrokenPipe
        {
            return Err(format!("write failed: {err}"));
        }
        return Ok(());
    };
    let archive = args
        .signed_output()
        .then(|| palisade_proto::discovery::scan::archive::pack(json, &Limits::DEFAULT))
        .transpose()
        .map_err(|e| e.to_string())?;
    let bytes = archive.as_ref().map_or(json, |a| a.bytes.as_slice());
    fs::write(path, bytes).map_err(|err| format!("cannot write {}: {err}", path.display()))?;
    if let Some(archive) = archive {
        eprintln!("Archive SHA-256: {}", archive.file_sha256);
        eprintln!("Scan key SHA-256: {}", archive.key_sha256);
    }
    Ok(())
}

fn default_device_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "offline-host".to_owned())
}

fn current_timestamp() -> Result<Timestamp, String> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a one-shot offline CLI scan stamps the current wall clock once"
    )]
    let now = SystemTime::now();
    let micros = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock is before UNIX epoch".to_owned())?
        .as_micros();
    let micros_i64 = i64::try_from(micros).map_err(|_| "system clock overflow".to_owned())?;
    Timestamp::from_unix_micros(micros_i64)
        .ok_or_else(|| "system clock outside valid timestamp range".to_owned())
}

fn run_inner(args: &ScanArgs) -> Result<Vec<u8>, String> {
    let scanned_at = current_timestamp()?;
    scan_to_json(args, scanned_at)
}

/// Scans `args.paths` and serialises a `palisade.offline-scan.v1` JSON document.
fn scan_to_json(args: &ScanArgs, scanned_at: Timestamp) -> Result<Vec<u8>, String> {
    let device_name = args
        .device
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(default_device_name, str::to_owned);
    let max_entries = args.max_entries.clamp(1, Limits::DEFAULT.max_items);

    let mut files = Vec::new();
    let mut partial = false;
    let probe_limit = max_entries + 1;
    for root in &args.paths {
        collect_files(root, 0, probe_limit, &mut files, &mut partial)?;
        if files.len() > max_entries {
            partial = true;
            files.truncate(max_entries);
            break;
        }
    }
    files.sort();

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
        now: scanned_at.unix_micros().div_euclid(1_000_000),
        clock_floor: None,
        protected: &protected,
        known_folders: None,
        flat_algorithms: AlgorithmSet::DEFAULT,
        hash_options: HashOptions::default(),
        max_in_memory: identity::MAX_IN_MEMORY,
        content_rules: None,
        admin_sids: None,
    };
    let tiers = if args.no_identity {
        Tiers::only(Tier::Hash)
    } else {
        Tiers::ALL
    };

    let mut entries = Vec::with_capacity(files.len());
    for file_path in &files {
        let Ok(id) = identify(file_path, tiers, &ctx) else {
            continue;
        };
        let record = match serde_json::to_value(&id) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let Ok(content) = IdentityContent::from_record(record) else {
            continue;
        };
        let Some(sha256) = content.sha256() else {
            continue;
        };
        let mut entry = Map::new();
        entry.insert(
            "path".to_owned(),
            Value::String(file_path.to_string_lossy().into_owned()),
        );
        entry.insert("sha256".to_owned(), Value::String(sha256.to_string()));
        if !args.no_identity {
            entry.insert(
                "identity".to_owned(),
                Value::Object(content.as_map().clone()),
            );
        }
        entries.push(Value::Object(entry));
    }

    let mut device = Map::new();
    device.insert("name".to_owned(), Value::String(device_name));
    if let Some(os) = args.os.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        device.insert("os".to_owned(), Value::String(os.to_owned()));
    }
    if let Some(os_build) = args
        .os_build
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        device.insert("os_build".to_owned(), Value::String(os_build.to_owned()));
    }
    if let Some(arch) = args
        .arch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        device.insert("arch".to_owned(), Value::String(arch.to_owned()));
    }

    partial |= entries.len() < files.len();
    let mut doc = json!({
        "schema": SCAN_SCHEMA,
        "scanned_at": scanned_at.to_string(),
        "device": Value::Object(device),
        "entries": entries,
    });
    // Older JSON-only importers reject unknown members. Carry coverage in the signed format.
    if partial && args.signed_output() {
        doc["partial"] = Value::Bool(true);
    }
    serde_json::to_vec_pretty(&doc).map_err(|e| format!("could not encode scan JSON: {e}"))
}

fn collect_files(
    path: &Path,
    depth: usize,
    max_entries: usize,
    out: &mut Vec<PathBuf>,
    partial: &mut bool,
) -> Result<(), String> {
    if depth > MAX_DEPTH {
        *partial = true;
        return Ok(());
    }
    if out.len() >= max_entries {
        return Ok(());
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot inspect {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_file() {
        out.push(path.to_path_buf());
        return Ok(());
    }
    if meta.is_dir() {
        let mut children: Vec<PathBuf> = fs::read_dir(path)
            .map_err(|e| format!("cannot read directory {}: {e}", path.display()))?
            .filter_map(|entry| {
                *partial |= entry.is_err();
                entry.ok()
            })
            .map(|e| e.path())
            .collect();
        children.sort();
        for child in children {
            if out.len() >= max_entries {
                break;
            }
            if collect_files(&child, depth + 1, max_entries, out, partial).is_err() {
                *partial = true;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use palisade_proto::discovery::scan::import;

    use super::*;

    #[test]
    fn offline_scan_round_trips_through_proto_importer() {
        let dir = std::env::temp_dir().join(format!("palisade-cli-scan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sub = dir.join("nested");
        fs::create_dir_all(&sub).unwrap();
        fs::write(dir.join("hello.ps1"), b"Write-Host 'hello'\n").unwrap();
        fs::write(sub.join("notes.txt"), b"sample payload bytes").unwrap();

        let args = ScanArgs {
            paths: vec![dir.clone()],
            device: Some("AIRGAP-01".to_owned()),
            os: Some("Windows 11 Enterprise".to_owned()),
            os_build: Some("26100.2314".to_owned()),
            arch: Some("x64".to_owned()),
            out: None,
            max_entries: 100,
            no_identity: false,
        };
        let ts = Timestamp::parse_utc("2026-11-30T12:00:00Z").unwrap();
        let bytes = scan_to_json(&args, ts).unwrap();

        let imported = import(&bytes, Limits::DEFAULT).unwrap();
        assert_eq!(imported.device.name, "AIRGAP-01");
        assert_eq!(imported.device.os.as_deref(), Some("Windows 11 Enterprise"));
        assert_eq!(imported.device.os_build.as_deref(), Some("26100.2314"));
        assert_eq!(imported.device.arch.as_deref(), Some("x64"));
        assert!(imported.outcome.rejected.is_empty());
        assert_eq!(imported.outcome.items.len(), 2);
        assert!(imported.outcome.items.iter().all(|i| i.sha256.is_some()));
        assert!(imported.outcome.items.iter().all(|i| i.identity.is_some()));

        // `--no-identity` omits identity records while preserving valid SHA-256 entries.
        let light_args = ScanArgs {
            no_identity: true,
            ..args
        };
        let light_bytes = scan_to_json(&light_args, ts).unwrap();
        let light_imported = import(&light_bytes, Limits::DEFAULT).unwrap();
        assert!(light_imported.outcome.rejected.is_empty());
        assert_eq!(light_imported.outcome.items.len(), 2);
        assert!(
            light_imported
                .outcome
                .items
                .iter()
                .all(|i| i.identity.is_none())
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
