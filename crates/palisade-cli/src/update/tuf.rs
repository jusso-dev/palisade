//! TUF 4-role repository tooling and air-gapped bundle export (`pal update`, #226).
//!
//! Air-gapped mirrors and relays cache the signed TUF metadata (`root`,
//! `timestamp`, `snapshot`, `targets`) and release artefacts produced by
//! `pal update bundle export` without needing any trust: clients verify the
//! full cryptographic chain against their pinned root and Authenticode
//! publisher SPKI pins.

use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use clap::{Subcommand, ValueEnum};
use palisade_proto::events::{BoundedVec, Sha256Hex, Text, Timestamp};
use palisade_proto::pki::{SignatureAlgorithm, SkewTolerance};
use palisade_proto::update::publisher::verify_authenticode_publisher_pins;
use palisade_proto::update::tuf::{
    DEFAULT_ROOT_THRESHOLD, DEFAULT_TIMESTAMP_EXPIRES_DAYS, MAX_TUF_ROOT_BYTES,
    MAX_TUF_SNAPSHOT_BYTES, MAX_TUF_TARGETS_BYTES, MAX_TUF_TIMESTAMP_BYTES, MetaFileRef,
    RoleDelegation, RootMetadata, RootRoles, SignedTufMetadata, SnapshotMetadata, TUF_SPEC_VERSION,
    TargetEntry, TargetsMetadata, TimestampMetadata, TufChannel, TufClientState, TufKeyPair,
    TufMetadataBundle, TufPlatform, TufRole, VerifiedTufMetadata,
};
use palisade_proto::update::{Arch, PackageDigests};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::local_file::read_bounded;
use crate::output::{Format, render};

use super::{ARCHES, after_days, now, package_name, parse_version};

/// Environment variable holding the base64 PKCS#8 TUF timestamp signing key
/// for `pal update tuf-refresh` (used by the scheduled refresh workflow).
pub const TUF_TIMESTAMP_KEY_ENV: &str = "PALISADE_TUF_TIMESTAMP_KEY";

/// Channel argument for TUF commands (`stable`, `beta`, `canary`).
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum TufChannelArg {
    /// Production stable release channel.
    Stable,
    /// Pre-release beta channel.
    Beta,
    /// Early canary channel.
    Canary,
}

impl From<TufChannelArg> for TufChannel {
    fn from(c: TufChannelArg) -> Self {
        match c {
            TufChannelArg::Stable => Self::Stable,
            TufChannelArg::Beta => Self::Beta,
            TufChannelArg::Canary => Self::Canary,
        }
    }
}

/// Platform argument for filtering TUF targets (`windows-x64`, `windows-arm64`).
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum TufPlatformArg {
    /// 64-bit x86 Windows (`windows-x64`).
    #[value(name = "windows-x64")]
    WindowsX64,
    /// 64-bit Arm Windows (`windows-arm64`).
    #[value(name = "windows-arm64")]
    WindowsArm64,
}

impl From<TufPlatformArg> for TufPlatform {
    fn from(p: TufPlatformArg) -> Self {
        match p {
            TufPlatformArg::WindowsX64 => Self::WindowsX64,
            TufPlatformArg::WindowsArm64 => Self::WindowsArm64,
        }
    }
}

/// Key algorithm for `pal update keygen`.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum KeyAlgorithmArg {
    /// ECDSA P-384 with SHA-384 (default, ADR 0017).
    P384,
    /// Pure Ed25519 (RFC 8032).
    Ed25519,
}

impl From<KeyAlgorithmArg> for SignatureAlgorithm {
    fn from(a: KeyAlgorithmArg) -> Self {
        match a {
            KeyAlgorithmArg::P384 => Self::EcdsaP384Sha384,
            KeyAlgorithmArg::Ed25519 => Self::Ed25519,
        }
    }
}

/// Subcommands under `pal update bundle`.
#[derive(Debug, Subcommand)]
pub enum BundleCommand {
    /// Export a verified TUF metadata and artefact bundle for air-gapped mirrors or relays.
    Export(BundleExportArgs),
}

/// Arguments for `pal update tuf-init`.
#[derive(Debug, clap::Args)]
pub struct TufInitArgs {
    /// Output directory for the TUF repository (`metadata/` + `targets/`).
    #[arg(long)]
    pub out: PathBuf,
    /// Directory containing release packages (`Palisade-<version>-<arch>.msi`).
    #[arg(long)]
    pub packages_dir: PathBuf,
    /// Release version (`major.minor.patch`).
    #[arg(long)]
    pub version: String,
    /// Release channel.
    #[arg(long, value_enum, default_value_t = TufChannelArg::Stable)]
    pub channel: TufChannelArg,
    /// Oldest installed version that may upgrade directly.
    #[arg(long, default_value = "0.0.0")]
    pub min_from_version: String,
    /// Mark targets as eligible for downgrade (still requires a #222 unlock token).
    #[arg(long)]
    pub allow_downgrade: bool,
    /// Whether installing the package requires a reboot.
    #[arg(long)]
    pub requires_reboot: bool,
    /// Offline root signing threshold (default 2-of-3).
    #[arg(long, default_value_t = DEFAULT_ROOT_THRESHOLD)]
    pub root_threshold: u8,
    /// Root metadata lifetime in days.
    #[arg(long, default_value_t = 365)]
    pub root_expires_days: u32,
    /// Targets metadata lifetime in days.
    #[arg(long, default_value_t = 30)]
    pub targets_expires_days: u32,
    /// Snapshot metadata lifetime in days.
    #[arg(long, default_value_t = 14)]
    pub snapshot_expires_days: u32,
    /// Timestamp metadata lifetime in days (default 7).
    #[arg(long, default_value_t = DEFAULT_TIMESTAMP_EXPIRES_DAYS)]
    pub timestamp_expires_days: u32,
    /// Authenticode publisher SPKI SHA-256 pin (leaf or intermediate). Repeat for multiple pins.
    #[arg(long = "publisher-spki")]
    pub publisher_spki: Vec<String>,
    /// Base64 PKCS#8 private key files for the `root` role. Repeat for threshold signing.
    #[arg(long = "root-key", required = true)]
    pub root_keys: Vec<PathBuf>,
    /// Base64 PKCS#8 private key files for the `targets` role.
    #[arg(long = "targets-key", required = true)]
    pub targets_keys: Vec<PathBuf>,
    /// Base64 PKCS#8 private key files for the `snapshot` role.
    #[arg(long = "snapshot-key", required = true)]
    pub snapshot_keys: Vec<PathBuf>,
    /// Base64 PKCS#8 private key files for the `timestamp` role.
    #[arg(long = "timestamp-key", required = true)]
    pub timestamp_keys: Vec<PathBuf>,
}

/// Arguments for `pal update tuf-refresh`.
#[derive(Debug, clap::Args)]
pub struct TufRefreshArgs {
    /// TUF repository directory (containing `metadata/` or top-level role JSON files).
    pub repo: PathBuf,
    /// Independently trusted pinned `root.json` (defaults to `<repo>/metadata/root.json`).
    #[arg(long)]
    pub trusted_root: Option<PathBuf>,
    /// New timestamp lifetime in days (default 7).
    #[arg(long, default_value_t = DEFAULT_TIMESTAMP_EXPIRES_DAYS)]
    pub expires_days: u32,
    /// Base64 PKCS#8 timestamp private key file (falls back to PALISADE_TUF_TIMESTAMP_KEY).
    #[arg(long = "timestamp-key")]
    pub timestamp_key: Option<PathBuf>,
}

/// Arguments for `pal update tuf-verify`.
#[derive(Debug, clap::Args)]
pub struct TufVerifyArgs {
    /// TUF repository directory (or exported bundle directory).
    pub repo: PathBuf,
    /// Independently trusted pinned `root.json` (e.g. `1.root.json`).
    #[arg(long)]
    pub trusted_root: PathBuf,
    /// Additional Authenticode publisher SPKI SHA-256 pins (leaf or intermediate).
    #[arg(long = "publisher-spki")]
    pub publisher_spki: Vec<String>,
    /// Fail if any target listed in `targets.json` is missing from `targets/`.
    #[arg(long)]
    pub require_all: bool,
    /// Print verification results as JSON.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `pal update bundle export`.
#[derive(Debug, clap::Args)]
pub struct BundleExportArgs {
    /// Source TUF repository directory.
    #[arg(long)]
    pub repo: PathBuf,
    /// Independently trusted pinned `root.json` to verify the repository before export.
    #[arg(long)]
    pub trusted_root: PathBuf,
    /// Destination directory for the air-gapped mirror bundle (created if absent).
    #[arg(long)]
    pub out: PathBuf,
    /// Export only targets matching this release channel.
    #[arg(long, value_enum)]
    pub channel: Option<TufChannelArg>,
    /// Export only targets matching this platform (`windows-x64` or `windows-arm64`).
    #[arg(long, value_enum)]
    pub platform: Option<TufPlatformArg>,
    /// Export only targets matching this release version (`major.minor.patch`).
    #[arg(long)]
    pub version: Option<String>,
    /// Additional Authenticode publisher SPKI SHA-256 pins to enforce before export.
    #[arg(long = "publisher-spki")]
    pub publisher_spki: Vec<String>,
    /// Fail if a matching target file is missing from the source repository.
    #[arg(long)]
    pub require_all: bool,
    /// Print the export summary as JSON.
    #[arg(long)]
    pub json: bool,
}

/// Verified TUF repository state loaded from disk, including its root chain files.
pub(crate) struct LoadedTufRepo {
    pub(crate) metadata_dir: PathBuf,
    pub(crate) targets_dir: PathBuf,
    pub(crate) verified: VerifiedTufMetadata,
    pub(crate) root_chain_files: Vec<(u64, PathBuf)>,
}

/// Parses `--publisher-spki` hex strings into validated [`Sha256Hex`] digests.
pub(crate) fn parse_spki_pins(raw: &[String]) -> Result<Vec<Sha256Hex>, String> {
    raw.iter()
        .map(|s| {
            s.trim()
                .to_ascii_lowercase()
                .parse::<Sha256Hex>()
                .map_err(|_| {
                    format!(
                        "--publisher-spki {s:?} must be 64 lowercase hexadecimal digits (SHA-256 of DER SPKI)"
                    )
                })
        })
        .collect()
}

fn read_tuf_key_file(path: &Path) -> Result<TufKeyPair, String> {
    let raw = Zeroizing::new(
        fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?,
    );
    let der = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(raw.trim().as_bytes())
            .map_err(|_| format!("{}: not standard base64", path.display()))?,
    );
    TufKeyPair::from_pkcs8_auto(&der).map_err(|e| {
        format!(
            "{}: invalid P-384 or Ed25519 PKCS#8 key ({e})",
            path.display()
        )
    })
}

fn read_tuf_key_env(var: &str) -> Result<TufKeyPair, String> {
    let raw = Zeroizing::new(
        std::env::var(var)
            .map_err(|_| format!("set {var} or pass --timestamp-key with a base64 PKCS#8 key"))?,
    );
    let der = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(raw.trim().as_bytes())
            .map_err(|_| format!("{var} is not standard base64"))?,
    );
    TufKeyPair::from_pkcs8_auto(&der)
        .map_err(|e| format!("{var}: invalid P-384 or Ed25519 PKCS#8 key ({e})"))
}

fn resolve_repo_dirs(repo: &Path) -> (PathBuf, PathBuf) {
    let nested_meta = repo.join("metadata");
    if nested_meta.is_dir() {
        (nested_meta, repo.join("targets"))
    } else {
        (repo.to_path_buf(), repo.join("targets"))
    }
}

fn load_trusted_root_metadata(path: &Path) -> Result<RootMetadata, String> {
    let max = u64::try_from(MAX_TUF_ROOT_BYTES).unwrap_or(u64::MAX);
    let bytes = read_bounded(path, max).map_err(|e| format!("{}: {e}", path.display()))?;
    let env = SignedTufMetadata::decode(TufRole::Root, &bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let root: RootMetadata = serde_json::from_slice(env.payload.as_bytes())
        .map_err(|_| format!("{}: invalid root metadata payload", path.display()))?;
    root.validate()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    root.verify_role_signatures(TufRole::Root, &env)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(root)
}

/// Loads and verifies a local TUF repository directory against `trusted_root_path`
/// at time `at`, automatically walking any consecutive `N.root.json` rotation chain.
pub(crate) fn load_and_verify_repo(
    repo: &Path,
    trusted_root_path: &Path,
    at: Timestamp,
) -> Result<LoadedTufRepo, String> {
    let (metadata_dir, targets_dir) = resolve_repo_dirs(repo);
    let trusted_root = load_trusted_root_metadata(trusted_root_path)?;

    // Discover consecutive rotation files: (trusted_root.version + 1).root.json, ...
    let mut root_chain_files: Vec<(u64, PathBuf)> = Vec::new();
    let mut root_chain_bytes: Vec<Vec<u8>> = Vec::new();
    let max_root = u64::try_from(MAX_TUF_ROOT_BYTES).unwrap_or(u64::MAX);
    let mut next_ver = trusted_root.version.saturating_add(1);
    loop {
        let candidate = metadata_dir.join(format!("{next_ver}.root.json"));
        if !candidate.is_file() {
            break;
        }
        let bytes = read_bounded(&candidate, max_root)
            .map_err(|e| format!("{}: {e}", candidate.display()))?;
        root_chain_files.push((next_ver, candidate));
        root_chain_bytes.push(bytes);
        next_ver = next_ver
            .checked_add(1)
            .ok_or_else(|| "TUF root version overflow".to_owned())?;
    }

    let read_role = |name: &str, max: usize| -> Result<Vec<u8>, String> {
        let path = metadata_dir.join(name);
        let limit = u64::try_from(max).unwrap_or(u64::MAX);
        read_bounded(&path, limit).map_err(|e| format!("{}: {e}", path.display()))
    };
    let timestamp_bytes = read_role("timestamp.json", MAX_TUF_TIMESTAMP_BYTES)?;
    let snapshot_bytes = read_role("snapshot.json", MAX_TUF_SNAPSHOT_BYTES)?;
    let targets_bytes = read_role("targets.json", MAX_TUF_TARGETS_BYTES)?;

    let chain_slices: Vec<&[u8]> = root_chain_bytes.iter().map(Vec::as_slice).collect();
    let bundle = TufMetadataBundle {
        root_chain: &chain_slices,
        timestamp: &timestamp_bytes,
        snapshot: &snapshot_bytes,
        targets: &targets_bytes,
    };

    let mut state = TufClientState::new(trusted_root).map_err(|e| e.to_string())?;
    let verified = state
        .verify_and_advance(&bundle, at, SkewTolerance::DEFAULT)
        .map_err(|e| e.to_string())?;

    Ok(LoadedTufRepo {
        metadata_dir,
        targets_dir,
        verified,
        root_chain_files,
    })
}

/// Runs `pal update tuf-init`.
pub fn run_tuf_init(args: TufInitArgs) -> Result<(), String> {
    let version = parse_version("--version", &args.version)?;
    let min_from_version = parse_version("--min-from-version", &args.min_from_version)?;
    let publisher_pins = parse_spki_pins(&args.publisher_spki)?;
    let issued_at = now()?;
    let root_expires = after_days(issued_at, args.root_expires_days)?;
    let targets_expires = after_days(issued_at, args.targets_expires_days)?;
    let snapshot_expires = after_days(issued_at, args.snapshot_expires_days)?;
    let timestamp_expires = after_days(issued_at, args.timestamp_expires_days)?;

    let root_kps = args
        .root_keys
        .iter()
        .map(|p| read_tuf_key_file(p))
        .collect::<Result<Vec<_>, _>>()?;
    let targets_kps = args
        .targets_keys
        .iter()
        .map(|p| read_tuf_key_file(p))
        .collect::<Result<Vec<_>, _>>()?;
    let snapshot_kps = args
        .snapshot_keys
        .iter()
        .map(|p| read_tuf_key_file(p))
        .collect::<Result<Vec<_>, _>>()?;
    let timestamp_kps = args
        .timestamp_keys
        .iter()
        .map(|p| read_tuf_key_file(p))
        .collect::<Result<Vec<_>, _>>()?;

    let mut all_pub_keys = Vec::new();
    for kp in root_kps
        .iter()
        .chain(&targets_kps)
        .chain(&snapshot_kps)
        .chain(&timestamp_kps)
    {
        if !all_pub_keys.contains(kp.public_key()) {
            all_pub_keys.push(kp.public_key().clone());
        }
    }

    let root_kids: Vec<_> = root_kps.iter().map(TufKeyPair::kid).collect();
    let targets_kids: Vec<_> = targets_kps.iter().map(TufKeyPair::kid).collect();
    let snapshot_kids: Vec<_> = snapshot_kps.iter().map(TufKeyPair::kid).collect();
    let timestamp_kids: Vec<_> = timestamp_kps.iter().map(TufKeyPair::kid).collect();

    let roles = RootRoles {
        root: RoleDelegation::new(&root_kids, args.root_threshold).map_err(|e| e.to_string())?,
        targets: RoleDelegation::new(&targets_kids, 1).map_err(|e| e.to_string())?,
        snapshot: RoleDelegation::new(&snapshot_kids, 1).map_err(|e| e.to_string())?,
        timestamp: RoleDelegation::new(&timestamp_kids, 1).map_err(|e| e.to_string())?,
    };
    let root_doc = RootMetadata::new(
        1,
        issued_at,
        root_expires,
        &all_pub_keys,
        roles,
        publisher_pins,
    )
    .map_err(|e| e.to_string())?;

    let metadata_dir = args.out.join("metadata");
    let targets_dir = args.out.join("targets");
    fs::create_dir_all(&metadata_dir)
        .map_err(|e| format!("cannot create {}: {e}", metadata_dir.display()))?;
    fs::create_dir_all(&targets_dir)
        .map_err(|e| format!("cannot create {}: {e}", targets_dir.display()))?;

    let mut entries = Vec::new();
    let channel: TufChannel = args.channel.into();
    for arch in ARCHES {
        let name = package_name(version, arch);
        let src = args.packages_dir.join(&name);
        if !src.is_file() {
            continue;
        }
        let bytes = fs::read(&src).map_err(|e| format!("cannot read {}: {e}", src.display()))?;
        let digests = PackageDigests::of(&bytes);
        let dest = targets_dir.join(&name);
        fs::write(&dest, &bytes).map_err(|e| format!("cannot write {}: {e}", dest.display()))?;
        entries.push(TargetEntry {
            name: Text::new(name).map_err(|_| "target filename too long".to_owned())?,
            length: digests.size,
            sha256: digests.sha256,
            sha512: digests.sha512,
            version,
            platform: TufPlatform::from_arch(arch),
            channel,
            min_from_version,
            allow_downgrade: args.allow_downgrade,
            requires_reboot: args.requires_reboot,
            release_notes_url: None,
            publisher_spki_pins: BoundedVec::default(),
        });
    }
    if entries.is_empty() {
        return Err(format!(
            "no release packages matching Palisade-{version}-<x64|arm64>.msi found in {}",
            args.packages_dir.display()
        ));
    }

    let targets_doc = TargetsMetadata {
        spec_version: TUF_SPEC_VERSION,
        role: TufRole::Targets,
        version: 1,
        issued_at,
        expires_at: targets_expires,
        targets: BoundedVec::new(entries).map_err(|_| "too many targets".to_owned())?,
    };
    let root_refs: Vec<&TufKeyPair> = root_kps.iter().collect();
    let targets_refs: Vec<&TufKeyPair> = targets_kps.iter().collect();
    let snapshot_refs: Vec<&TufKeyPair> = snapshot_kps.iter().collect();
    let timestamp_refs: Vec<&TufKeyPair> = timestamp_kps.iter().collect();

    let root_bytes = SignedTufMetadata::sign(TufRole::Root, &root_doc, &root_refs)
        .and_then(|e| e.encode(TufRole::Root))
        .map_err(|e| e.to_string())?;
    let targets_bytes = SignedTufMetadata::sign(TufRole::Targets, &targets_doc, &targets_refs)
        .and_then(|e| e.encode(TufRole::Targets))
        .map_err(|e| e.to_string())?;
    let snapshot_doc = SnapshotMetadata {
        spec_version: TUF_SPEC_VERSION,
        role: TufRole::Snapshot,
        version: 1,
        issued_at,
        expires_at: snapshot_expires,
        targets: MetaFileRef::of(TufRole::Targets, targets_doc.version, &targets_bytes)
            .map_err(|e| e.to_string())?,
    };
    let snapshot_bytes = SignedTufMetadata::sign(TufRole::Snapshot, &snapshot_doc, &snapshot_refs)
        .and_then(|e| e.encode(TufRole::Snapshot))
        .map_err(|e| e.to_string())?;
    let timestamp_doc = TimestampMetadata {
        spec_version: TUF_SPEC_VERSION,
        role: TufRole::Timestamp,
        version: 1,
        issued_at,
        expires_at: timestamp_expires,
        snapshot: MetaFileRef::of(TufRole::Snapshot, snapshot_doc.version, &snapshot_bytes)
            .map_err(|e| e.to_string())?,
    };
    let timestamp_bytes =
        SignedTufMetadata::sign(TufRole::Timestamp, &timestamp_doc, &timestamp_refs)
            .and_then(|e| e.encode(TufRole::Timestamp))
            .map_err(|e| e.to_string())?;

    for (name, bytes) in [
        ("1.root.json", &root_bytes),
        ("root.json", &root_bytes),
        ("targets.json", &targets_bytes),
        ("snapshot.json", &snapshot_bytes),
        ("timestamp.json", &timestamp_bytes),
    ] {
        let path = metadata_dir.join(name);
        fs::write(&path, bytes).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    }

    println!(
        "pal update: initialized TUF repository in {} (root v1, threshold {}/{}, {} target(s), timestamp expires {})",
        args.out.display(),
        args.root_threshold,
        root_kps.len(),
        targets_doc.targets.len(),
        timestamp_expires,
    );
    Ok(())
}

/// Runs `pal update tuf-refresh`: bumps `timestamp.json` version and expiry.
pub fn run_tuf_refresh(args: TufRefreshArgs) -> Result<(), String> {
    if args.expires_days == 0 {
        return Err("--expires-days must be at least 1".to_owned());
    }
    let (metadata_dir, _) = resolve_repo_dirs(&args.repo);
    let trusted_root_path = args
        .trusted_root
        .unwrap_or_else(|| metadata_dir.join("root.json"));
    let trusted_root = load_trusted_root_metadata(&trusted_root_path)?;

    // Read existing snapshot and previous timestamp version (even if expired).
    let snapshot_path = metadata_dir.join("snapshot.json");
    let snapshot_bytes = read_bounded(
        &snapshot_path,
        u64::try_from(MAX_TUF_SNAPSHOT_BYTES).unwrap_or(u64::MAX),
    )
    .map_err(|e| format!("{}: {e}", snapshot_path.display()))?;
    let snapshot_env =
        SignedTufMetadata::decode(TufRole::Snapshot, &snapshot_bytes).map_err(|e| e.to_string())?;
    trusted_root
        .verify_role_signatures(TufRole::Snapshot, &snapshot_env)
        .map_err(|e| e.to_string())?;
    let snapshot: SnapshotMetadata = serde_json::from_slice(snapshot_env.payload.as_bytes())
        .map_err(|_| "invalid snapshot.json payload".to_owned())?;
    snapshot.validate().map_err(|e| e.to_string())?;

    let ts_path = metadata_dir.join("timestamp.json");
    let prev_version = if ts_path.is_file() {
        let prev_bytes = read_bounded(
            &ts_path,
            u64::try_from(MAX_TUF_TIMESTAMP_BYTES).unwrap_or(u64::MAX),
        )
        .map_err(|e| format!("{}: {e}", ts_path.display()))?;
        let prev_env = SignedTufMetadata::decode(TufRole::Timestamp, &prev_bytes)
            .map_err(|e| e.to_string())?;
        let prev: TimestampMetadata = serde_json::from_slice(prev_env.payload.as_bytes())
            .map_err(|_| "invalid existing timestamp.json payload".to_owned())?;
        prev.version
    } else {
        0
    };
    let next_version = prev_version
        .checked_add(1)
        .ok_or_else(|| "timestamp version overflow".to_owned())?;

    let key = match &args.timestamp_key {
        Some(path) => read_tuf_key_file(path)?,
        None => read_tuf_key_env(TUF_TIMESTAMP_KEY_ENV)?,
    };

    let issued_at = now()?;
    let expires_at = after_days(issued_at, args.expires_days)?;
    let new_ts = TimestampMetadata {
        spec_version: TUF_SPEC_VERSION,
        role: TufRole::Timestamp,
        version: next_version,
        issued_at,
        expires_at,
        snapshot: MetaFileRef::of(TufRole::Snapshot, snapshot.version, &snapshot_bytes)
            .map_err(|e| e.to_string())?,
    };
    let signed_ts =
        SignedTufMetadata::sign(TufRole::Timestamp, &new_ts, &[&key]).map_err(|e| e.to_string())?;
    trusted_root
        .verify_role_signatures(TufRole::Timestamp, &signed_ts)
        .map_err(|e| format!("refreshed timestamp does not verify under trusted root: {e}"))?;
    let encoded = signed_ts
        .encode(TufRole::Timestamp)
        .map_err(|e| e.to_string())?;

    let tmp = metadata_dir.join(".timestamp.json.tmp");
    fs::write(&tmp, &encoded).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, &ts_path).map_err(|e| format!("cannot replace {}: {e}", ts_path.display()))?;

    println!(
        "pal update: refreshed {} to version {} (snapshot v{}, expires {})",
        ts_path.display(),
        next_version,
        snapshot.version,
        expires_at,
    );
    Ok(())
}

/// Runs `pal update tuf-verify`.
pub fn run_tuf_verify(args: TufVerifyArgs) -> Result<(), String> {
    let extra_pins = parse_spki_pins(&args.publisher_spki)?;
    let at = now()?;
    let loaded = load_and_verify_repo(&args.repo, &args.trusted_root, at)?;
    let verified = &loaded.verified;
    let mut target_reports = Vec::new();

    for target in verified.targets.targets.iter() {
        let file_path = loaded.targets_dir.join(target.name.as_str());
        if !file_path.is_file() {
            if args.require_all {
                return Err(format!("missing target artefact: {}", file_path.display()));
            }
            target_reports.push(json!({
                "name": target.name.as_str(),
                "version": target.version,
                "platform": target.platform,
                "channel": target.channel,
                "status": "skipped",
            }));
            continue;
        }
        let bytes = read_bounded(&file_path, target.length)
            .map_err(|e| format!("{}: {e}", file_path.display()))?;
        target
            .check_package(&PackageDigests::of(&bytes))
            .map_err(|e| format!("{}: {e}", target.name.as_str()))?;

        let mut combined_pins = Vec::new();
        for &p in verified.root.publisher_spki_pins.iter() {
            if !combined_pins.contains(&p) {
                combined_pins.push(p);
            }
        }
        for &p in target.publisher_spki_pins.iter() {
            if !combined_pins.contains(&p) {
                combined_pins.push(p);
            }
        }
        for &p in &extra_pins {
            if !combined_pins.contains(&p) {
                combined_pins.push(p);
            }
        }

        let auth_status = if combined_pins.is_empty() {
            "unchecked".to_owned()
        } else {
            let pub_info = verify_authenticode_publisher_pins(&bytes, &combined_pins)
                .map_err(|e| format!("{}: {e}", target.name.as_str()))?;
            format!("verified ({})", pub_info.match_kind.as_str())
        };
        target_reports.push(json!({
            "name": target.name.as_str(),
            "version": target.version,
            "platform": target.platform,
            "channel": target.channel,
            "length": target.length,
            "sha256": target.sha256,
            "authenticode": auth_status,
            "status": "verified",
        }));
    }

    let report = json!({
        "verified": true,
        "root_version": verified.root.version,
        "targets_version": verified.targets.version,
        "snapshot_version": verified.snapshot.version,
        "timestamp_version": verified.timestamp.version,
        "timestamp_expires_at": verified.timestamp.expires_at,
        "targets": target_reports,
    });

    if args.json {
        print!("{}", render(&report, Format::Json, false));
    } else {
        println!(
            "ok: TUF chain verified (root v{}, snapshot v{}, targets v{}, timestamp v{}, expires {})",
            verified.root.version,
            verified.snapshot.version,
            verified.targets.version,
            verified.timestamp.version,
            verified.timestamp.expires_at,
        );
    }
    Ok(())
}

/// Runs `pal update bundle export`: verifies a TUF repository and exports the
/// signed metadata (including root rotation chain) and matching verified
/// targets into a directory for untrusted air-gapped mirrors or relays.
pub fn run_bundle_export(args: BundleExportArgs) -> Result<(), String> {
    let extra_pins = parse_spki_pins(&args.publisher_spki)?;
    let filter_version = args
        .version
        .as_deref()
        .map(|v| parse_version("--version", v))
        .transpose()?;
    let filter_channel = args.channel.map(TufChannel::from);
    let filter_platform = args.platform.map(TufPlatform::from);

    let at = now()?;
    let loaded = load_and_verify_repo(&args.repo, &args.trusted_root, at)?;
    let verified = &loaded.verified;

    let out_meta = args.out.join("metadata");
    let out_targets = args.out.join("targets");
    fs::create_dir_all(&out_meta)
        .map_err(|e| format!("cannot create {}: {e}", out_meta.display()))?;
    fs::create_dir_all(&out_targets)
        .map_err(|e| format!("cannot create {}: {e}", out_targets.display()))?;

    // Copy the pinned starting root and every verified consecutive root rotation file.
    let mut exported_roots = Vec::new();
    let start_root_ver = load_trusted_root_metadata(&args.trusted_root)?.version;
    let start_root_name = format!("{start_root_ver}.root.json");
    fs::copy(&args.trusted_root, out_meta.join(&start_root_name))
        .map_err(|e| format!("cannot copy {}: {e}", args.trusted_root.display()))?;
    exported_roots.push(start_root_name);

    let mut latest_root_src = args.trusted_root.clone();
    for (ver, path) in &loaded.root_chain_files {
        let name = format!("{ver}.root.json");
        fs::copy(path, out_meta.join(&name))
            .map_err(|e| format!("cannot copy {}: {e}", path.display()))?;
        exported_roots.push(name);
        latest_root_src = path.clone();
    }
    fs::copy(&latest_root_src, out_meta.join("root.json"))
        .map_err(|e| format!("cannot copy latest root: {e}"))?;

    for role_file in ["timestamp.json", "snapshot.json", "targets.json"] {
        let src = loaded.metadata_dir.join(role_file);
        fs::copy(&src, out_meta.join(role_file))
            .map_err(|e| format!("cannot copy {}: {e}", src.display()))?;
    }

    // Export matching targets after verifying length, SHA-256, SHA-512, and any SPKI pins.
    let mut exported_targets = Vec::new();
    for target in verified.targets.targets.iter() {
        if filter_version.is_some_and(|v| target.version != v)
            || filter_channel.is_some_and(|c| target.channel != c)
            || filter_platform.is_some_and(|p| target.platform != p)
        {
            continue;
        }
        let src = loaded.targets_dir.join(target.name.as_str());
        if !src.is_file() {
            if args.require_all {
                return Err(format!("missing target artefact: {}", src.display()));
            }
            continue;
        }
        let bytes =
            read_bounded(&src, target.length).map_err(|e| format!("{}: {e}", src.display()))?;
        target
            .check_package(&PackageDigests::of(&bytes))
            .map_err(|e| format!("{}: {e}", target.name.as_str()))?;

        let mut combined_pins = Vec::new();
        for &p in verified.root.publisher_spki_pins.iter() {
            if !combined_pins.contains(&p) {
                combined_pins.push(p);
            }
        }
        for &p in target.publisher_spki_pins.iter() {
            if !combined_pins.contains(&p) {
                combined_pins.push(p);
            }
        }
        for &p in &extra_pins {
            if !combined_pins.contains(&p) {
                combined_pins.push(p);
            }
        }
        if !combined_pins.is_empty() {
            verify_authenticode_publisher_pins(&bytes, &combined_pins)
                .map_err(|e| format!("{}: {e}", target.name.as_str()))?;
        }

        let dest = out_targets.join(target.name.as_str());
        fs::write(&dest, &bytes).map_err(|e| format!("cannot write {}: {e}", dest.display()))?;

        // Copy matching CycloneDX SBOM sidecar if present next to the package.
        let arch_label = match target.platform.to_arch() {
            Arch::X86_64 => "x64",
            Arch::Aarch64 => "arm64",
        };
        let sbom_name = format!("palisade-{}-{arch_label}.cdx.json", target.version);
        let sbom_src = loaded.targets_dir.join(&sbom_name);
        if sbom_src.is_file() {
            fs::copy(&sbom_src, out_targets.join(&sbom_name))
                .map_err(|e| format!("cannot copy {}: {e}", sbom_src.display()))?;
        }

        exported_targets.push(json!({
            "name": target.name.as_str(),
            "version": target.version,
            "platform": target.platform,
            "channel": target.channel,
            "length": target.length,
            "sha256": target.sha256,
        }));
    }

    let summary: Value = json!({
        "format": "palisade-tuf-bundle-v1",
        "exported_at": at,
        "root_version": verified.root.version,
        "root_chain": exported_roots,
        "timestamp_version": verified.timestamp.version,
        "timestamp_expires_at": verified.timestamp.expires_at,
        "snapshot_version": verified.snapshot.version,
        "targets_version": verified.targets.version,
        "targets": exported_targets,
    });
    let index_bytes = serde_json::to_vec_pretty(&summary)
        .map_err(|e| format!("cannot encode bundle.json: {e}"))?;
    fs::write(args.out.join("bundle.json"), index_bytes)
        .map_err(|e| format!("cannot write bundle.json: {e}"))?;

    if args.json {
        print!("{}", render(&summary, Format::Json, false));
    } else {
        println!(
            "pal update: exported air-gapped TUF bundle to {} (root v{}, timestamp v{}, {} target(s))",
            args.out.display(),
            verified.root.version,
            verified.timestamp.version,
            exported_targets.len(),
        );
    }
    Ok(())
}
