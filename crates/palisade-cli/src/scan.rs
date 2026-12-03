//! `pal scan`: offline directory inventory scanner emitting
//! inventory JSON or a signed, compressed .palscan archive (#73).
//!
//! Scans one or more local files or directories without following symbolic
//! links, computes file identities with `palisade-fileid`, optionally
//! enumerates installed software and user-writable directories, and writes a
//! `palisade.offline-scan.v1` document that `palisade-server` (and
//! `palisade_proto::discovery::scan::import`) can ingest directly.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Write as _};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{ArgAction, Args, ValueEnum};
use palisade_fileid::authenticode::{RevocationSet, TrustConfig, ValidityPolicy};
use palisade_fileid::catalog::{
    CatalogSource, CatalogStore, CatalogStoreBuilder, StoreLimits, ValidityOptions,
};
use palisade_fileid::filetype::{Classification, FileKind, PeSubKind, classify};
use palisade_fileid::hash::{AlgorithmSet, HashOptions};
use palisade_fileid::identity::{
    self, Field, IdentityContext, ProtectedList, Tier, Tiers, identify,
};
use palisade_proto::comms::repo::IdentityContent;
use palisade_proto::discovery::scan::{SCAN_SCHEMA, ScanWritablePath};
use palisade_proto::discovery::{InstalledProgram, Limits};
use palisade_proto::events::Timestamp;
use serde_json::{Map, Value, json};

/// Maximum directory recursion depth.
const MAX_DEPTH: usize = 64;
/// Maximum number of worker threads allowed for `--threads`.
const MAX_THREADS: usize = 64;
/// Maximum roles recorded on `device.roles`.
const MAX_DEVICE_ROLES: usize = 64;
/// Maximum directories inspected during `--writable-paths` enumeration.
const MAX_WRITABLE_DIRS: usize = 100_000;

/// Content kind filters accepted by `pal scan --kinds`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum ScanKind {
    /// Include every file kind (the default).
    All,
    /// Any file with executable content (`PE`, scripts, installers, packages, JAR, ELF, Mach-O).
    Executable,
    /// Executable binaries (`PE` exe/scr/efi, legacy executables, ELF, Mach-O).
    Exe,
    /// Dynamic-link libraries (`PE` dll/cpl/ocx/resource-only).
    Dll,
    /// Kernel-mode drivers (`PE` driver).
    Driver,
    /// Scripts, registry imports, shell links, HTA and CHM files.
    Script,
    /// Installer packages (`MSI`, `MSP`, `MST`, `MSM`, `CAB`).
    Installer,
    /// App packages and bundles (`MSIX`, `APPX`, bundles).
    Package,
    /// Java archives (`JAR`).
    Jar,
    /// Non-executable content (text, generic archives, unknown).
    Other,
}

impl ScanKind {
    fn matches(self, c: &Classification) -> bool {
        match self {
            Self::All => true,
            Self::Executable => c.is_executable_content(),
            Self::Exe => match c.content_kind {
                FileKind::Pe => c.pe.as_ref().is_none_or(|p| {
                    matches!(p.sub_kind, PeSubKind::Exe | PeSubKind::Scr | PeSubKind::Efi)
                }),
                FileKind::Ne16
                | FileKind::Le
                | FileKind::Lx
                | FileKind::Mz16
                | FileKind::Com
                | FileKind::Elf
                | FileKind::MachO => true,
                _ => false,
            },
            Self::Dll => {
                c.content_kind == FileKind::Pe
                    && c.pe.as_ref().is_some_and(|p| {
                        matches!(
                            p.sub_kind,
                            PeSubKind::Dll
                                | PeSubKind::Cpl
                                | PeSubKind::Ocx
                                | PeSubKind::ResourceOnly
                        )
                    })
            }
            Self::Driver => {
                c.content_kind == FileKind::Pe
                    && c.pe
                        .as_ref()
                        .is_some_and(|p| p.sub_kind == PeSubKind::Driver)
            }
            Self::Script => matches!(
                c.content_kind,
                FileKind::Script(_) | FileKind::Reg | FileKind::Hta | FileKind::Chm | FileKind::Lnk
            ),
            Self::Installer => matches!(
                c.content_kind,
                FileKind::Msi | FileKind::Msp | FileKind::Mst | FileKind::Msm | FileKind::Cab
            ),
            Self::Package => matches!(
                c.content_kind,
                FileKind::Msix | FileKind::Appx | FileKind::MsixBundle | FileKind::AppxBundle
            ),
            Self::Jar => c.content_kind == FileKind::Jar,
            Self::Other => !c.is_executable_content(),
        }
    }
}

/// Arguments for `pal scan`.
#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Files or directories to scan recursively (symbolic links are skipped).
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
    /// Additional files or directories to scan (repeatable).
    #[arg(long = "paths", value_name = "PATH", action = ArgAction::Append)]
    pub extra_paths: Vec<PathBuf>,
    /// Exclude matching paths, directory names, or globs (`*`, `?`, `**`). Repeatable.
    #[arg(long = "omit", value_name = "PATTERN", action = ArgAction::Append)]
    pub omit: Vec<String>,
    /// Comma-separated file kinds to include (defaults to all files).
    #[arg(long = "kinds", value_enum, value_delimiter = ',')]
    pub kinds: Vec<ScanKind>,
    /// Directory of `.cat` catalog files used to resolve catalog-signed binaries.
    #[arg(long, value_name = "DIR")]
    pub catroot: Option<PathBuf>,
    /// Identity tiers to compute: `all`, a maximum tier (`t0`..`t5`, expanding to `t0..=tN`),
    /// or an explicit tier spec such as `t0..t3` or `t0,t2`. `t2` (hashing) is always included.
    #[arg(long, default_value = "all", value_parser = parse_scan_tiers)]
    pub tiers: Tiers,
    /// Enumerate and identify non-benign NTFS alternate data streams when supported.
    #[arg(long)]
    pub include_ads: bool,
    /// Skip files larger than this many bytes (marks the scan partial if any file is skipped).
    #[arg(long, value_name = "BYTES")]
    pub max_file_size: Option<u64>,
    /// Number of worker threads for file identification (1..=64).
    #[arg(long, value_name = "N")]
    pub threads: Option<usize>,
    /// Reduce host impact (defaults to 1 thread and yields between files).
    #[arg(long)]
    pub low_priority: bool,
    /// Mounted offline image root directory; remaps recorded paths to `<DRIVE>:\...`.
    #[arg(long, value_name = "MOUNT")]
    pub root: Option<PathBuf>,
    /// Drive letter used when remapping `--root` paths (default: `C`).
    #[arg(long, default_value_t = 'C', value_name = "LETTER", value_parser = parse_drive_letter)]
    pub drive_letter: char,
    /// Device name recorded in the scan file (defaults to `COMPUTERNAME` / `HOSTNAME`).
    #[arg(long)]
    pub device: Option<String>,
    /// Operating system description recorded in `device.os`.
    #[arg(long)]
    pub os: Option<String>,
    /// Operating system build recorded in `device.os_build`.
    #[arg(long)]
    pub os_build: Option<String>,
    /// Device role tag recorded in `device.roles` (repeatable).
    #[arg(long = "role", value_name = "ROLE", action = ArgAction::Append)]
    pub roles: Vec<String>,
    /// Enumerate user-writable directories under scanned roots into `writable_paths`.
    #[arg(long)]
    pub writable_paths: bool,
    /// Skip collecting installed-software inventory records on supported hosts.
    #[arg(long)]
    pub no_software: bool,
    /// Attach pre-exported installed-software inventory JSON records (`programs`).
    #[arg(long, value_name = "JSON", conflicts_with = "no_software")]
    pub software_file: Option<PathBuf>,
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

/// Parses `--tiers` for `pal scan`. A bare tier (`t0`..`t5`) expands to
/// `t0..=tN` (maximum identity tier); ranges (`t0..t3`), lists (`t0,t2`), and
/// `all` delegate directly to [`Tiers`].
pub fn parse_scan_tiers(spec: &str) -> Result<Tiers, String> {
    let trimmed = spec.trim();
    if let Some(max_tier) = parse_single_max_tier(trimmed) {
        let mut tiers = Tiers::EMPTY;
        for t in Tier::ALL {
            tiers.insert(t);
            if t == max_tier {
                break;
            }
        }
        return Ok(tiers);
    }
    trimmed
        .parse()
        .map_err(|e: identity::TierParseError| e.to_string())
}

fn parse_single_max_tier(spec: &str) -> Option<Tier> {
    match spec.to_ascii_lowercase().as_str() {
        "t0" => Some(Tier::Stat),
        "t1" => Some(Tier::Classify),
        "t2" => Some(Tier::Hash),
        "t3" => Some(Tier::Trust),
        "t4" => Some(Tier::Context),
        "t5" => Some(Tier::Deep),
        _ => None,
    }
}

fn parse_drive_letter(spec: &str) -> Result<char, String> {
    let mut chars = spec.trim().trim_end_matches(':').chars();
    let Some(c) = chars.next() else {
        return Err("drive letter must be a single ASCII letter A-Z".to_owned());
    };
    if chars.next().is_some() || !c.is_ascii_alphabetic() {
        return Err("drive letter must be a single ASCII letter A-Z".to_owned());
    }
    Ok(c.to_ascii_uppercase())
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

/// Optional `--root` mount mapping from host path prefix to `<DRIVE>:\...`.
struct RootRemapper {
    mount_raw: PathBuf,
    mount_canon: PathBuf,
    drive_letter: char,
}

impl RootRemapper {
    fn new(mount: &Path, drive_letter: char) -> Result<Self, String> {
        let meta = fs::metadata(mount).map_err(|e| {
            format!(
                "--root {}: cannot inspect mount directory: {e}",
                mount.display()
            )
        })?;
        if !meta.is_dir() {
            return Err(format!("--root {}: not a directory", mount.display()));
        }
        let mount_canon = fs::canonicalize(mount).unwrap_or_else(|_| mount.to_path_buf());
        Ok(Self {
            mount_raw: mount.to_path_buf(),
            mount_canon,
            drive_letter: drive_letter.to_ascii_uppercase(),
        })
    }

    fn resolve_target(&self, path: &Path) -> PathBuf {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.mount_raw.join(path)
        }
    }

    fn remap(&self, path: &Path) -> String {
        let owned_rel = path
            .strip_prefix(&self.mount_raw)
            .or_else(|_| path.strip_prefix(&self.mount_canon))
            .ok()
            .map(Path::to_path_buf)
            .or_else(|| {
                fs::canonicalize(path).ok().and_then(|c| {
                    c.strip_prefix(&self.mount_canon)
                        .ok()
                        .map(Path::to_path_buf)
                })
            });

        let Some(rel) = owned_rel else {
            return path.to_string_lossy().into_owned();
        };

        let mut parts = Vec::new();
        for comp in rel.components() {
            if let Component::Normal(seg) = comp {
                parts.push(seg.to_string_lossy().into_owned());
            }
        }
        if parts.is_empty() {
            format!("{}:\\", self.drive_letter)
        } else {
            format!("{}:\\{}", self.drive_letter, parts.join("\\"))
        }
    }
}

fn format_recorded_path(path: &Path, remapper: Option<&RootRemapper>) -> String {
    match remapper {
        Some(r) => r.remap(path),
        None => path.to_string_lossy().into_owned(),
    }
}

/// Normalised case-insensitive exclude matcher for `--omit`.
#[derive(Debug, Clone)]
struct OmitMatcher {
    patterns: Vec<OmitPattern>,
}

#[derive(Debug, Clone)]
enum OmitPattern {
    Segment(String),
    PathGlob(String),
    PathPrefix(String),
}

impl OmitMatcher {
    fn new(raw: &[String]) -> Self {
        let mut patterns = Vec::new();
        for item in raw {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            let norm = normalize_match_text(trimmed);
            if norm.is_empty() {
                continue;
            }
            if norm.contains(['*', '?']) {
                patterns.push(OmitPattern::PathGlob(norm));
            } else if norm.contains('/') {
                patterns.push(OmitPattern::PathPrefix(
                    norm.trim_end_matches('/').to_owned(),
                ));
            } else {
                patterns.push(OmitPattern::Segment(norm));
            }
        }
        Self { patterns }
    }

    fn matches(&self, raw_path: &Path, remapper: Option<&RootRemapper>) -> bool {
        if self.patterns.is_empty() {
            return false;
        }
        let raw_norm = normalize_match_text(&raw_path.to_string_lossy());
        let remapped_norm = remapper.map(|r| normalize_match_text(&r.remap(raw_path)));
        for pat in &self.patterns {
            if pattern_matches(pat, &raw_norm)
                || remapped_norm
                    .as_deref()
                    .is_some_and(|m| pattern_matches(pat, m))
            {
                return true;
            }
        }
        false
    }
}

fn normalize_match_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_sep = false;
    for ch in s.chars() {
        let mapped = if ch == '\\' {
            '/'
        } else {
            ch.to_ascii_lowercase()
        };
        if mapped == '/' {
            if !prev_sep {
                out.push('/');
            }
            prev_sep = true;
        } else {
            out.push(mapped);
            prev_sep = false;
        }
    }
    out
}

fn pattern_matches(pat: &OmitPattern, path: &str) -> bool {
    match pat {
        OmitPattern::Segment(seg) => path.split('/').any(|part| part == seg),
        OmitPattern::PathPrefix(prefix) => {
            if path == prefix {
                return true;
            }
            if let Some(rest) = path.strip_prefix(prefix.as_str())
                && rest.starts_with('/')
            {
                return true;
            }
            // Also match relative path prefix (e.g. `foo/bar` inside `/tmp/x/foo/bar/baz`).
            if !prefix.starts_with('/') && !prefix.contains(':') {
                let needle = format!("/{prefix}");
                if path.ends_with(&needle) || path.contains(&format!("{needle}/")) {
                    return true;
                }
            }
            false
        }
        OmitPattern::PathGlob(glob) => {
            if !glob.contains('/') {
                return path.split('/').any(|part| glob_match(glob, part));
            }
            if glob_match(glob, path) {
                return true;
            }
            // Allow relative globs like `nested/*.txt` to match suffixes of absolute paths.
            if !glob.starts_with('/') && !glob.starts_with("**/") && !glob.contains(':') {
                let suffix_glob = format!("**/{glob}");
                return glob_match(&suffix_glob, path);
            }
            false
        }
    }
}

/// Iterative glob matcher supporting `?`, `*` (within a path segment), and `**`
/// (across zero or more path segments).
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut memo: Vec<Vec<Option<bool>>> = vec![vec![None; t.len() + 1]; p.len() + 1];

    fn rec(p: &[char], t: &[char], pi: usize, ti: usize, memo: &mut [Vec<Option<bool>>]) -> bool {
        if let Some(cached) = memo[pi][ti] {
            return cached;
        }
        let ans = if pi == p.len() {
            ti == t.len()
        } else if pi + 1 < p.len() && p[pi] == '*' && p[pi + 1] == '*' {
            // Skip `**/` when matching zero segments, or consume any character.
            let skip_star = if pi + 2 < p.len() && p[pi + 2] == '/' {
                rec(p, t, pi + 3, ti, memo)
            } else {
                rec(p, t, pi + 2, ti, memo)
            };
            skip_star || (ti < t.len() && rec(p, t, pi, ti + 1, memo))
        } else if p[pi] == '*' {
            rec(p, t, pi + 1, ti, memo)
                || (ti < t.len() && t[ti] != '/' && rec(p, t, pi, ti + 1, memo))
        } else if p[pi] == '?' {
            ti < t.len() && t[ti] != '/' && rec(p, t, pi + 1, ti + 1, memo)
        } else {
            ti < t.len() && p[pi] == t[ti] && rec(p, t, pi + 1, ti + 1, memo)
        };
        memo[pi][ti] = Some(ans);
        ans
    }

    rec(&p, &t, 0, 0, &mut memo)
}

fn load_catalog_store(
    args: &ScanArgs,
    remapper: Option<&RootRemapper>,
    trust: &TrustConfig,
    now_secs: i64,
) -> Result<Option<CatalogStore>, String> {
    let (dir, explicit) = if let Some(dir) = args.catroot.as_ref() {
        (dir.clone(), true)
    } else if let Some(r) = remapper {
        let candidate = r.mount_raw.join("Windows").join("System32").join("CatRoot");
        if fs::metadata(&candidate).is_ok_and(|m| m.is_dir()) {
            (candidate, false)
        } else {
            return Ok(None);
        }
    } else {
        return Ok(None);
    };

    if !fs::metadata(&dir).is_ok_and(|m| m.is_dir()) {
        return Err(format!(
            "--catroot {}: not a readable directory",
            dir.display()
        ));
    }
    let mut builder = CatalogStoreBuilder::new(StoreLimits::default())
        .trust(CatalogSource::System, trust.clone())
        .validity(ValidityOptions {
            policy: ValidityPolicy::default(),
            revocation: RevocationSet::new(),
            tsa_trust: trust.clone(),
            now: now_secs,
            clock_floor: None,
        });
    let report = builder.add_dir(CatalogSource::System, &dir);
    let bad = report.errors.len() + report.recorded.saturating_sub(report.valid);
    if explicit {
        if bad > 0 {
            return Err(format!(
                "--catroot {}: {bad} catalog file(s) could not be loaded or verified",
                dir.display()
            ));
        }
        if report.valid == 0 {
            return Err(format!(
                "--catroot {}: no catalog files were found there",
                dir.display()
            ));
        }
    } else if report.valid == 0 {
        return Ok(None);
    }
    Ok(Some(builder.build()))
}

fn resolve_scan_targets(
    args: &ScanArgs,
    remapper: Option<&RootRemapper>,
) -> Result<Vec<PathBuf>, String> {
    let mut raw: Vec<PathBuf> = args
        .paths
        .iter()
        .chain(args.extra_paths.iter())
        .cloned()
        .collect();
    if raw.is_empty() {
        if let Some(r) = remapper {
            raw.push(r.mount_raw.clone());
        } else {
            return Err(
                "specify at least one path (positional, `--paths`, or `--root <MOUNT>`)".to_owned(),
            );
        }
    }
    if let Some(r) = remapper {
        Ok(raw.into_iter().map(|p| r.resolve_target(&p)).collect())
    } else {
        Ok(raw)
    }
}

fn effective_threads(args: &ScanArgs) -> Result<usize, String> {
    if let Some(n) = args.threads {
        if n == 0 || n > MAX_THREADS {
            return Err(format!("--threads must be between 1 and {MAX_THREADS}"));
        }
        return Ok(n);
    }
    if args.low_priority {
        return Ok(1);
    }
    let avail = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    Ok(avail.clamp(1, 8))
}

fn effective_tiers(args: &ScanArgs) -> Tiers {
    if args.no_identity {
        let mut t = Tiers::only(Tier::Hash);
        if args.include_ads {
            t.insert(Tier::Context);
        }
        return t;
    }
    let mut t = args.tiers;
    // `palisade.offline-scan.v1` entries always require a SHA-256 digest.
    t.insert(Tier::Hash);
    if args.include_ads {
        t.insert(Tier::Context);
    }
    t
}

fn file_matches_kinds(path: &Path, kinds: &[ScanKind]) -> Result<bool, io::Error> {
    if kinds.is_empty() || kinds.contains(&ScanKind::All) {
        return Ok(true);
    }
    let mut file = File::open(path)?;
    let name_hint: Option<&OsStr> = path.file_name();
    let classification = classify(&mut file, name_hint);
    Ok(kinds.iter().any(|k| k.matches(&classification)))
}

struct WalkConfig<'a> {
    max_entries: usize,
    max_file_size: Option<u64>,
    omit: &'a OmitMatcher,
    kinds: &'a [ScanKind],
    remapper: Option<&'a RootRemapper>,
    low_priority: bool,
}

fn collect_files(
    path: &Path,
    depth: usize,
    cfg: &WalkConfig<'_>,
    out: &mut Vec<PathBuf>,
    partial: &mut bool,
) -> Result<(), String> {
    if depth > MAX_DEPTH {
        *partial = true;
        return Ok(());
    }
    if out.len() >= cfg.max_entries {
        return Ok(());
    }
    if cfg.omit.matches(path, cfg.remapper) {
        return Ok(());
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot inspect {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_file() {
        if let Some(limit) = cfg.max_file_size
            && meta.len() > limit
        {
            *partial = true;
            return Ok(());
        }
        match file_matches_kinds(path, cfg.kinds) {
            Ok(true) => out.push(path.to_path_buf()),
            Ok(false) => {}
            Err(_) => {
                *partial = true;
            }
        }
        if cfg.low_priority {
            std::thread::yield_now();
        }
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
            if out.len() >= cfg.max_entries {
                break;
            }
            if collect_files(&child, depth + 1, cfg, out, partial).is_err() {
                *partial = true;
            }
        }
    }
    Ok(())
}

fn build_entry(
    recorded_path: String,
    id: &identity::FileIdentity,
    no_identity: bool,
) -> Option<Value> {
    let record = serde_json::to_value(id).ok()?;
    let content = IdentityContent::from_record(record).ok()?;
    let sha256 = content.sha256()?;
    let mut entry = Map::new();
    entry.insert("path".to_owned(), Value::String(recorded_path));
    entry.insert("sha256".to_owned(), Value::String(sha256.to_string()));
    if !no_identity {
        entry.insert(
            "identity".to_owned(),
            Value::Object(content.as_map().clone()),
        );
    }
    Some(Value::Object(entry))
}

fn identify_one_file(
    file_path: &Path,
    tiers: Tiers,
    ctx: &IdentityContext<'_>,
    args: &ScanArgs,
    remapper: Option<&RootRemapper>,
    partial: &AtomicBool,
) -> Vec<Value> {
    let Ok(id) = identify(file_path, tiers, ctx) else {
        partial.store(true, Ordering::Relaxed);
        return Vec::new();
    };
    let recorded_base = format_recorded_path(file_path, remapper);
    let mut results = Vec::new();
    match build_entry(recorded_base.clone(), &id, args.no_identity) {
        Some(entry) => results.push(entry),
        None => {
            partial.store(true, Ordering::Relaxed);
            return results;
        }
    }

    if args.include_ads {
        match &id.fs.streams {
            Field::Computed(streams) => {
                if streams.truncated {
                    partial.store(true, Ordering::Relaxed);
                }
                for stream in streams.streams.iter().filter(|s| s.benign.is_none()) {
                    let mut stream_os = file_path.as_os_str().to_owned();
                    stream_os.push(":");
                    stream_os.push(&stream.name);
                    let stream_path = PathBuf::from(stream_os);
                    let recorded_stream = format!("{recorded_base}:{}", stream.name);
                    if let Ok(sid) = identify(&stream_path, tiers, ctx)
                        && let Some(entry) = build_entry(recorded_stream, &sid, args.no_identity)
                    {
                        results.push(entry);
                    } else {
                        partial.store(true, Ordering::Relaxed);
                    }
                }
            }
            Field::Unavailable(_)
            | Field::NotRequested
            | Field::NotApplicable
            | Field::NotYetSupported(_) => {
                // Non-NTFS or non-Windows hosts cannot enumerate ADS; mark partial cleanly.
                partial.store(true, Ordering::Relaxed);
            }
        }
    }
    if args.low_priority {
        std::thread::yield_now();
    }
    results
}

fn identify_files_parallel(
    files: &[PathBuf],
    tiers: Tiers,
    ctx: &IdentityContext<'_>,
    args: &ScanArgs,
    remapper: Option<&RootRemapper>,
    threads: usize,
    partial: &mut bool,
) -> Vec<Value> {
    let worker_count = threads.min(files.len().max(1));
    let had_partial = AtomicBool::new(*partial);
    let mut slots: Vec<Vec<Value>> = (0..files.len()).map(|_| Vec::new()).collect();

    if worker_count <= 1 {
        for (slot, file_path) in slots.iter_mut().zip(files.iter()) {
            *slot = identify_one_file(file_path, tiers, ctx, args, remapper, &had_partial);
        }
    } else {
        let next = AtomicUsize::new(0);
        let collected: std::sync::Mutex<Vec<(usize, Vec<Value>)>> =
            std::sync::Mutex::new(Vec::with_capacity(files.len()));
        std::thread::scope(|scope| {
            for _ in 0..worker_count {
                scope.spawn(|| {
                    let mut local = Vec::new();
                    loop {
                        let idx = next.fetch_add(1, Ordering::Relaxed);
                        let Some(file_path) = files.get(idx) else {
                            break;
                        };
                        let rows =
                            identify_one_file(file_path, tiers, ctx, args, remapper, &had_partial);
                        local.push((idx, rows));
                    }
                    if let Ok(mut guard) = collected.lock() {
                        guard.extend(local);
                    }
                });
            }
        });
        if let Ok(guard) = collected.into_inner() {
            for (idx, rows) in guard {
                if let Some(slot) = slots.get_mut(idx) {
                    *slot = rows;
                }
            }
        }
    }

    *partial = had_partial.load(Ordering::Relaxed);
    let mut entries = Vec::with_capacity(files.len());
    for slot in slots {
        entries.extend(slot);
    }
    entries
}

fn collect_installed_programs(
    args: &ScanArgs,
    device_name: &str,
) -> Result<Vec<InstalledProgram>, String> {
    if args.no_software {
        return Ok(Vec::new());
    }
    if let Some(path) = args.software_file.as_ref() {
        let bytes = fs::read(path)
            .map_err(|e| format!("cannot read --software-file {}: {e}", path.display()))?;
        let mut programs: Vec<InstalledProgram> = serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid --software-file {}: {e}", path.display()))?;
        for prog in &mut programs {
            if prog.device_name.is_none() {
                prog.device_name = Some(device_name.to_owned());
            }
        }
        return Ok(programs);
    }
    // Mounted offline images do not query the host OS registry.
    if args.root.is_some() {
        return Ok(Vec::new());
    }
    Ok(platform_installed_programs(device_name))
}

#[cfg(windows)]
fn platform_installed_programs(device_name: &str) -> Vec<InstalledProgram> {
    use windows_registry::{CURRENT_USER, Key, LOCAL_MACHINE};

    let sources: [(&Key, &str); 3] = [
        (LOCAL_MACHINE, crate::os_ids::UNINSTALL_KEY),
        (LOCAL_MACHINE, crate::os_ids::UNINSTALL_KEY_WOW64),
        (CURRENT_USER, crate::os_ids::UNINSTALL_KEY),
    ];

    let mut seen: BTreeSet<(String, Option<String>, Option<String>)> = BTreeSet::new();
    let mut out = Vec::new();
    for (hive, subkey_path) in sources {
        let Ok(root) = hive.open(subkey_path) else {
            continue;
        };
        let Ok(children) = root.keys() else {
            continue;
        };
        for child_name in children {
            let Ok(child) = root.open(&child_name) else {
                continue;
            };
            let Ok(display_name) = child.get_string("DisplayName") else {
                continue;
            };
            let name = display_name.trim().to_owned();
            if name.is_empty() {
                continue;
            }
            let version = child
                .get_string("DisplayVersion")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let publisher = child
                .get_string("Publisher")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let install_location = child
                .get_string("InstallLocation")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let dedup_key = (
                name.to_ascii_lowercase(),
                version.as_deref().map(str::to_ascii_lowercase),
                publisher.as_deref().map(str::to_ascii_lowercase),
            );
            if !seen.insert(dedup_key) {
                continue;
            }
            out.push(InstalledProgram {
                name,
                version,
                publisher,
                install_location,
                device_name: Some(device_name.to_owned()),
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));
    out
}

#[cfg(not(windows))]
fn platform_installed_programs(_device_name: &str) -> Vec<InstalledProgram> {
    Vec::new()
}

fn collect_writable_paths(
    targets: &[PathBuf],
    omit: &OmitMatcher,
    remapper: Option<&RootRemapper>,
    partial: &mut bool,
) -> Vec<ScanWritablePath> {
    let dir_roots: Vec<PathBuf> = targets
        .iter()
        .filter(|p| {
            fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        })
        .cloned()
        .collect();
    if dir_roots.is_empty() {
        return Vec::new();
    }
    platform_writable_paths(&dir_roots, omit, remapper, partial)
}

#[cfg(windows)]
fn platform_writable_paths(
    dir_roots: &[PathBuf],
    omit: &OmitMatcher,
    remapper: Option<&RootRemapper>,
    partial: &mut bool,
) -> Vec<ScanWritablePath> {
    use palisade_fileid::fsctx::acl::EvaluationOptions;
    use palisade_fileid::fsctx::writable::{
        EnumerateOptions, WritabilityCache, enumerate_user_writable_dirs,
    };
    use palisade_fileid::win::access::{OsDirectories, os_standard_user_rights};

    let roots: Vec<String> = dir_roots
        .iter()
        .filter(|p| !omit.matches(p, remapper))
        .filter_map(|p| p.to_str().map(str::to_owned))
        .collect();
    if roots.is_empty() {
        return Vec::new();
    }
    let mut source = OsDirectories;
    let options = EvaluationOptions::default();
    let bounds = EnumerateOptions {
        max_depth: MAX_DEPTH,
        max_dirs: MAX_WRITABLE_DIRS,
        prune_writable: true,
    };
    let mut cache = WritabilityCache::default();
    cache.set_os_check(Some(os_standard_user_rights));
    let Ok(found) =
        enumerate_user_writable_dirs(&roots, &mut source, &options, &bounds, &mut cache);
    if found.truncated {
        *partial = true;
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for dir in found.dirs {
        let path = Path::new(&dir.path);
        if omit.matches(path, remapper) {
            continue;
        }
        let recorded = format_recorded_path(path, remapper);
        if seen.insert(recorded.clone()) {
            out.push(ScanWritablePath {
                path: recorded,
                unreadable: dir.unreadable,
            });
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

#[cfg(not(windows))]
fn platform_writable_paths(
    dir_roots: &[PathBuf],
    omit: &OmitMatcher,
    remapper: Option<&RootRemapper>,
    partial: &mut bool,
) -> Vec<ScanWritablePath> {
    use std::collections::VecDeque;

    let mut queue: VecDeque<(PathBuf, usize)> = dir_roots.iter().cloned().map(|p| (p, 0)).collect();
    let mut visited: usize = 0;
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();

    while let Some((dir, depth)) = queue.pop_front() {
        if visited >= MAX_WRITABLE_DIRS {
            *partial = true;
            break;
        }
        if omit.matches(&dir, remapper) {
            continue;
        }
        visited += 1;
        let Ok(meta) = fs::symlink_metadata(&dir) else {
            let recorded = format_recorded_path(&dir, remapper);
            if seen.insert(recorded.clone()) {
                out.push(ScanWritablePath {
                    path: recorded,
                    unreadable: true,
                });
            }
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        #[cfg(unix)]
        let world_writable = {
            use std::os::unix::fs::PermissionsExt as _;
            meta.permissions().mode() & 0o002 != 0
        };
        #[cfg(not(unix))]
        let world_writable = false;

        if world_writable {
            let recorded = format_recorded_path(&dir, remapper);
            if seen.insert(recorded.clone()) {
                out.push(ScanWritablePath {
                    path: recorded,
                    unreadable: false,
                });
            }
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            let recorded = format_recorded_path(&dir, remapper);
            if seen.insert(recorded.clone()) {
                out.push(ScanWritablePath {
                    path: recorded,
                    unreadable: true,
                });
            }
            continue;
        };
        if depth >= MAX_DEPTH {
            *partial = true;
            continue;
        }
        let mut children: Vec<PathBuf> = entries
            .filter_map(|e| {
                *partial |= e.is_err();
                e.ok()
            })
            .map(|e| e.path())
            .filter(|p| {
                fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
            })
            .collect();
        children.sort();
        for child in children {
            queue.push_back((child, depth + 1));
        }
    }

    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// Scans `args.paths` and serialises a `palisade.offline-scan.v1` JSON document.
fn scan_to_json(args: &ScanArgs, scanned_at: Timestamp) -> Result<Vec<u8>, String> {
    let remapper = args
        .root
        .as_deref()
        .map(|mount| RootRemapper::new(mount, args.drive_letter))
        .transpose()?;
    let targets = resolve_scan_targets(args, remapper.as_ref())?;
    let threads = effective_threads(args)?;
    let omit = OmitMatcher::new(&args.omit);

    let device_name = args
        .device
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(default_device_name, str::to_owned);
    let max_entries = args.max_entries.clamp(1, Limits::DEFAULT.max_items);

    let mut files = Vec::new();
    let mut partial = false;
    let probe_limit = max_entries.saturating_add(1);
    let walk_cfg = WalkConfig {
        max_entries: probe_limit,
        max_file_size: args.max_file_size,
        omit: &omit,
        kinds: &args.kinds,
        remapper: remapper.as_ref(),
        low_priority: args.low_priority,
    };
    for target in &targets {
        collect_files(target, 0, &walk_cfg, &mut files, &mut partial)?;
        if files.len() > max_entries {
            partial = true;
            files.truncate(max_entries);
            break;
        }
    }
    files.sort();
    files.dedup();

    let trust = TrustConfig::default();
    let now_secs = scanned_at.unix_micros().div_euclid(1_000_000);
    let catalogs = load_catalog_store(args, remapper.as_ref(), &trust, now_secs)?;
    let revocation = RevocationSet::default();
    let validity = ValidityPolicy::default();
    let protected = ProtectedList::defaults();
    let ctx = IdentityContext {
        code_trust: &trust,
        tsa_trust: &trust,
        catalogs: catalogs.as_ref(),
        revocation: &revocation,
        validity: &validity,
        now: now_secs,
        clock_floor: None,
        protected: &protected,
        known_folders: None,
        flat_algorithms: AlgorithmSet::DEFAULT,
        hash_options: HashOptions::default(),
        max_in_memory: identity::MAX_IN_MEMORY,
        content_rules: None,
        admin_sids: None,
    };
    let tiers = effective_tiers(args);

    let entries = identify_files_parallel(
        &files,
        tiers,
        &ctx,
        args,
        remapper.as_ref(),
        threads,
        &mut partial,
    );

    let programs = collect_installed_programs(args, &device_name)?;
    let writable_paths = if args.writable_paths {
        collect_writable_paths(&targets, &omit, remapper.as_ref(), &mut partial)
    } else {
        Vec::new()
    };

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
    let clean_roles: Vec<Value> = args
        .roles
        .iter()
        .map(|r| r.trim())
        .filter(|r| !r.is_empty())
        .take(MAX_DEVICE_ROLES)
        .map(|r| Value::String(r.to_owned()))
        .collect();
    if !clean_roles.is_empty() {
        device.insert("roles".to_owned(), Value::Array(clean_roles));
    }
    if let Some(arch) = args
        .arch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        device.insert("arch".to_owned(), Value::String(arch.to_owned()));
    }

    let mut doc = Map::new();
    doc.insert("schema".to_owned(), Value::String(SCAN_SCHEMA.to_owned()));
    doc.insert(
        "scanned_at".to_owned(),
        Value::String(scanned_at.to_string()),
    );
    doc.insert("device".to_owned(), Value::Object(device));
    if partial {
        doc.insert("partial".to_owned(), Value::Bool(true));
    }
    doc.insert("entries".to_owned(), Value::Array(entries));
    if !programs.is_empty() {
        let encoded = serde_json::to_value(&programs)
            .map_err(|e| format!("could not encode software inventory: {e}"))?;
        doc.insert("programs".to_owned(), encoded);
    }
    if args.writable_paths {
        let encoded = serde_json::to_value(&writable_paths)
            .map_err(|e| format!("could not encode writable paths: {e}"))?;
        doc.insert("writable_paths".to_owned(), encoded);
    }

    serde_json::to_vec_pretty(&json!(doc)).map_err(|e| format!("could not encode scan JSON: {e}"))
}

#[cfg(test)]
mod tests {
    use palisade_proto::discovery::scan::import;

    use super::*;

    fn test_args(paths: Vec<PathBuf>) -> ScanArgs {
        ScanArgs {
            paths,
            extra_paths: Vec::new(),
            omit: Vec::new(),
            kinds: Vec::new(),
            catroot: None,
            tiers: Tiers::ALL,
            include_ads: false,
            max_file_size: None,
            threads: None,
            low_priority: false,
            root: None,
            drive_letter: 'C',
            device: Some("AIRGAP-01".to_owned()),
            os: Some("Windows 11 Enterprise".to_owned()),
            os_build: Some("26100.2314".to_owned()),
            roles: Vec::new(),
            arch: None,
            writable_paths: false,
            no_software: true,
            software_file: None,
            out: None,
            max_entries: 100,
            no_identity: false,
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("palisade-cli-scan-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn offline_scan_round_trips_through_proto_importer() {
        let dir = temp_dir("roundtrip");
        let sub = dir.join("nested");
        fs::create_dir_all(&sub).unwrap();
        fs::write(dir.join("hello.ps1"), b"Write-Host 'hello'\n").unwrap();
        fs::write(sub.join("notes.txt"), b"sample payload bytes").unwrap();

        let mut args = test_args(vec![dir.clone()]);
        args.arch = Some("x64".to_owned());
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

    #[test]
    fn omit_kinds_max_file_size_and_tiers_filter_scan_output() {
        let dir = temp_dir("filters");
        let skipped = dir.join("cache");
        fs::create_dir_all(&skipped).unwrap();
        fs::write(dir.join("run.ps1"), b"Write-Host 'ok'\n").unwrap();
        fs::write(dir.join("readme.txt"), b"plain text notes").unwrap();
        fs::write(dir.join("huge.ps1"), vec![b'x'; 2048]).unwrap();
        fs::write(skipped.join("ignored.ps1"), b"Write-Host 'skip'\n").unwrap();

        let ts = Timestamp::parse_utc("2026-11-30T12:00:00Z").unwrap();
        let mut args = test_args(vec![dir.clone()]);
        args.omit = vec!["cache".to_owned()];
        args.kinds = vec![ScanKind::Script];
        args.max_file_size = Some(512);
        args.tiers = parse_scan_tiers("t1").unwrap();
        args.threads = Some(2);
        args.roles = vec!["workstation".to_owned(), "finance".to_owned()];

        let bytes = scan_to_json(&args, ts).unwrap();
        let imported = import(&bytes, Limits::DEFAULT).unwrap();
        assert!(imported.partial, "oversized file should mark scan partial");
        assert_eq!(imported.device.roles, vec!["workstation", "finance"]);
        assert_eq!(imported.outcome.items.len(), 1);
        assert!(
            imported.outcome.items[0]
                .path
                .as_deref()
                .is_some_and(|p| p.ends_with("run.ps1"))
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn root_mount_remaps_paths_and_writable_paths_and_software_file() {
        let mount = temp_dir("mount");
        let app_dir = mount.join("Program Files").join("Acme");
        let drop_dir = mount.join("ProgramData").join("Drop");
        fs::create_dir_all(&app_dir).unwrap();
        fs::create_dir_all(&drop_dir).unwrap();
        fs::write(app_dir.join("tool.ps1"), b"Write-Host 'hi'\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&drop_dir, fs::Permissions::from_mode(0o777)).unwrap();
        }

        let sw_path = mount.join("software.json");
        fs::write(
            &sw_path,
            serde_json::to_vec(&vec![InstalledProgram {
                name: "Acme Suite".to_owned(),
                version: Some("3.4.0".to_owned()),
                publisher: Some("Acme Corp".to_owned()),
                install_location: Some(r"C:\Program Files\Acme".to_owned()),
                device_name: None,
            }])
            .unwrap(),
        )
        .unwrap();

        let ts = Timestamp::parse_utc("2026-11-30T12:00:00Z").unwrap();
        let mut args = test_args(Vec::new());
        args.root = Some(mount.clone());
        args.drive_letter = 'D';
        args.omit = vec!["software.json".to_owned()];
        args.writable_paths = true;
        args.no_software = false;
        args.software_file = Some(sw_path);
        args.low_priority = true;

        let bytes = scan_to_json(&args, ts).unwrap();
        let imported = import(&bytes, Limits::DEFAULT).unwrap();
        assert_eq!(imported.outcome.items.len(), 1);
        assert_eq!(
            imported.outcome.items[0].path.as_deref(),
            Some(r"D:\Program Files\Acme\tool.ps1")
        );
        assert_eq!(imported.outcome.programs.len(), 1);
        assert_eq!(imported.outcome.programs[0].name, "Acme Suite");
        assert_eq!(
            imported.outcome.programs[0].device_name.as_deref(),
            Some("AIRGAP-01")
        );

        #[cfg(unix)]
        {
            assert!(
                imported
                    .writable_paths
                    .iter()
                    .any(|w| w.path == r"D:\ProgramData\Drop" && !w.unreadable),
                "expected remapped writable path, got {:?}",
                imported.writable_paths
            );
        }

        let _ = fs::remove_dir_all(&mount);
    }

    #[test]
    fn explicit_empty_or_missing_catroot_fails_closed() {
        let dir = temp_dir("catroot-empty");
        let empty_cat = dir.join("cats");
        fs::create_dir_all(&empty_cat).unwrap();
        fs::write(dir.join("a.ps1"), b"Write-Host 1\n").unwrap();

        let ts = Timestamp::parse_utc("2026-11-30T12:00:00Z").unwrap();
        let mut args = test_args(vec![dir.clone()]);
        args.catroot = Some(empty_cat);
        let err = scan_to_json(&args, ts).unwrap_err();
        assert!(err.contains("--catroot"), "unexpected error: {err}");

        args.catroot = Some(dir.join("missing-catroot"));
        let err = scan_to_json(&args, ts).unwrap_err();
        assert!(err.contains("--catroot"), "unexpected error: {err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_scan_tiers_expands_max_tier_and_accepts_ranges() {
        let t2 = parse_scan_tiers("t2").unwrap();
        assert!(t2.contains(Tier::Stat));
        assert!(t2.contains(Tier::Classify));
        assert!(t2.contains(Tier::Hash));
        assert!(!t2.contains(Tier::Trust));

        let range = parse_scan_tiers("t0..t3").unwrap();
        assert!(range.contains(Tier::Trust));
        assert!(!range.contains(Tier::Context));

        assert!(parse_scan_tiers("all").unwrap().contains(Tier::Deep));
        assert!(parse_scan_tiers("bogus").is_err());
    }

    #[test]
    fn include_ads_marks_partial_on_non_windows_and_keeps_base_entry() {
        let dir = temp_dir("ads");
        fs::write(dir.join("sample.ps1"), b"Write-Host 'ads'\n").unwrap();
        let ts = Timestamp::parse_utc("2026-11-30T12:00:00Z").unwrap();
        let mut args = test_args(vec![dir.clone()]);
        args.include_ads = true;

        let bytes = scan_to_json(&args, ts).unwrap();
        let imported = import(&bytes, Limits::DEFAULT).unwrap();
        assert_eq!(imported.outcome.items.len(), 1);
        #[cfg(not(windows))]
        assert!(imported.partial);

        let _ = fs::remove_dir_all(&dir);
    }
}
