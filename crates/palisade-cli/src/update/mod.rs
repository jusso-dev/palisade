//! `pal update`: write, sign and verify the signed update manifests of a
//! release (#226), in the format the agent's self-update reads
//! (`palisade_proto::update`, #66).
//!
//! A release has one manifest per architecture,
//! `palisade-<version>-<arch>-update.json`, next to its package
//! `Palisade-<version>-<arch>.msi`. The release pipeline runs
//! `pal update sign` with the `update-signing` key from its environment.
//! The key is never on disk in the repository and never on a command line.
//! Anyone can run `pal update verify` to check downloaded manifests, and the
//! packages beside them, against the published public keys.

pub mod tuf;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use clap::{Subcommand, ValueEnum};
use palisade_proto::events::Timestamp;
use palisade_proto::pki::{
    KeyPurpose, PublicKey, SignatureAlgorithm, SkewTolerance, SoftwareSigner,
};
use palisade_proto::update::tuf::TufKeyPair;
use palisade_proto::update::{
    AgentVersion, Arch, Channel, PackageDigests, SignedManifest, UpdateManifest, UpdateRoot,
};
use zeroize::Zeroizing;

pub use tuf::{BundleCommand, KeyAlgorithmArg};

/// The environment variable that holds the signing key: the base64 of an
/// unencrypted PKCS#8 P-384 private key.
pub const KEY_ENV: &str = "PALISADE_UPDATE_SIGNING_KEY";

/// The default lifetime of a manifest, in days. Short enough that a
/// withheld manifest goes stale within a week (freeze protection).
const DEFAULT_EXPIRES_DAYS: u32 = 7;

/// Every architecture a release has a package for.
const ARCHES: [Arch; 2] = [Arch::X86_64, Arch::Aarch64];

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Write a manifest for each package in a directory and sign it with the
    /// key in the PALISADE_UPDATE_SIGNING_KEY environment variable.
    Sign {
        /// The directory with `Palisade-<version>-<arch>.msi` for x64 and
        /// arm64. Each manifest is written there as
        /// `palisade-<version>-<arch>-update.json`.
        dir: PathBuf,
        /// The release version (`major.minor.patch`; the agent updates to
        /// releases only).
        #[arg(long)]
        version: String,
        /// The manifest version: higher than every manifest published
        /// before, re-signings included (for example the signing time in
        /// seconds).
        #[arg(long)]
        manifest_version: u64,
        /// Days until the manifests expire.
        #[arg(long, default_value_t = DEFAULT_EXPIRES_DAYS)]
        expires_days: u32,
        /// The release channel.
        #[arg(long, value_enum, default_value_t = ChannelArg::Stable)]
        channel: ChannelArg,
        /// The oldest installed version that may upgrade straight to this
        /// one. The default lets every version upgrade.
        #[arg(long, default_value = "0.0.0")]
        min_from_version: String,
        /// Whether installing the packages needs a restart.
        #[arg(long)]
        requires_reboot: bool,
        /// The release notes URL (https).
        #[arg(long)]
        release_notes_url: Option<String>,
    },
    /// Verify manifests' signatures and dates, and the package each names
    /// if it is in the same directory. Exits non-zero on any failure.
    Verify {
        /// The manifest files.
        #[arg(required = true)]
        manifests: Vec<PathBuf>,
        /// An update-signing public key (DER or PEM SubjectPublicKeyInfo).
        /// Repeat it to trust several keys.
        #[arg(long = "key", required = true)]
        keys: Vec<PathBuf>,
        /// How many of the keys must have signed.
        #[arg(long, default_value_t = 1)]
        threshold: u8,
        /// Fail if a package a manifest names is missing.
        #[arg(long)]
        require_all: bool,
    },
    /// Write a new update-signing key pair: the private key as base64
    /// PKCS#8 (the value of PALISADE_UPDATE_SIGNING_KEY) and the public key
    /// as PEM. For the one-time setup; see docs/releasing.md.
    Keygen {
        /// The private key file to write; it must not exist.
        #[arg(long)]
        private: PathBuf,
        /// The public key file to write; it must not exist.
        #[arg(long)]
        public: PathBuf,
        /// Key algorithm (`p384` default per ADR 0017, or `ed25519` for TUF roles).
        #[arg(long, value_enum, default_value_t = KeyAlgorithmArg::P384)]
        algorithm: KeyAlgorithmArg,
    },
    /// Initialize a 4-role TUF update repository (`root`, `targets`, `snapshot`, `timestamp`).
    TufInit(tuf::TufInitArgs),
    /// Refresh the short-lived TUF `timestamp.json` role in a repository.
    TufRefresh(tuf::TufRefreshArgs),
    /// Verify a TUF repository chain (`root` rotation -> `timestamp` -> `snapshot` -> `targets`).
    TufVerify(tuf::TufVerifyArgs),
    /// Manage air-gapped TUF update bundles for untrusted mirrors and relays.
    Bundle {
        #[command(subcommand)]
        command: BundleCommand,
    },
}

/// `--channel`.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum ChannelArg {
    /// The default channel.
    Stable,
    /// Long-term support.
    Lts,
    /// Early builds.
    Preview,
}

impl From<ChannelArg> for Channel {
    fn from(c: ChannelArg) -> Self {
        match c {
            ChannelArg::Stable => Self::Stable,
            ChannelArg::Lts => Self::Lts,
            ChannelArg::Preview => Self::Preview,
        }
    }
}

pub fn run(command: Command) -> ExitCode {
    let result = match command {
        Command::Sign {
            dir,
            version,
            manifest_version,
            expires_days,
            channel,
            min_from_version,
            requires_reboot,
            release_notes_url,
        } => sign(&SignArgs {
            dir: &dir,
            version: &version,
            manifest_version,
            expires_days,
            channel: channel.into(),
            min_from_version: &min_from_version,
            requires_reboot,
            release_notes_url: release_notes_url.as_deref(),
        }),
        Command::Verify {
            manifests,
            keys,
            threshold,
            require_all,
        } => verify(&manifests, &keys, threshold, require_all),
        Command::Keygen {
            private,
            public,
            algorithm,
        } => keygen(&private, &public, algorithm.into()),
        Command::TufInit(args) => tuf::run_tuf_init(args),
        Command::TufRefresh(args) => tuf::run_tuf_refresh(args),
        Command::TufVerify(args) => tuf::run_tuf_verify(args),
        Command::Bundle {
            command: BundleCommand::Export(args),
        } => tuf::run_bundle_export(args),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("pal update: {error}");
            ExitCode::FAILURE
        }
    }
}

/// The architecture in release file names (`x64`, `arm64`).
const fn arch_name(arch: Arch) -> &'static str {
    match arch {
        Arch::X86_64 => "x64",
        Arch::Aarch64 => "arm64",
    }
}

/// A manifest's file name.
fn manifest_name(version: AgentVersion, arch: Arch) -> String {
    format!("palisade-{version}-{}-update.json", arch_name(arch))
}

/// The package a manifest describes, as `pal xtask dist` names it.
pub(crate) fn package_name(version: AgentVersion, arch: Arch) -> String {
    format!("Palisade-{version}-{}.msi", arch_name(arch))
}

/// Trusted time for a one-shot CLI is the wall clock; the agent uses its
/// own trusted time (#220).
pub(crate) fn now() -> Result<Timestamp, String> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a one-shot CLI reads the wall clock once; it has no Clock (#29)"
    )]
    let now = SystemTime::now();
    let micros = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "the clock is before 1970".to_owned())?
        .as_micros();
    i64::try_from(micros)
        .ok()
        .and_then(Timestamp::from_unix_micros)
        .ok_or_else(|| "the clock is out of range".to_owned())
}

fn after_days(t: Timestamp, days: u32) -> Result<Timestamp, String> {
    t.unix_micros()
        .checked_add(i64::from(days) * 86_400 * 1_000_000)
        .and_then(Timestamp::from_unix_micros)
        .ok_or_else(|| "--expires-days is out of range".to_owned())
}

fn parse_version(flag: &str, text: &str) -> Result<AgentVersion, String> {
    AgentVersion::from_str(text)
        .map_err(|_| format!("{flag} {text:?} is not a major.minor.patch release version"))
}

struct SignArgs<'a> {
    dir: &'a Path,
    version: &'a str,
    manifest_version: u64,
    expires_days: u32,
    channel: Channel,
    min_from_version: &'a str,
    requires_reboot: bool,
    release_notes_url: Option<&'a str>,
}

fn sign(args: &SignArgs<'_>) -> Result<(), String> {
    let version = parse_version("--version", args.version)?;
    let min_from_version = parse_version("--min-from-version", args.min_from_version)?;
    if min_from_version >= version {
        return Err("--min-from-version must be older than --version".to_owned());
    }
    if args.expires_days == 0 {
        return Err("--expires-days must be at least 1".to_owned());
    }
    let release_notes_url = match args.release_notes_url {
        None => None,
        Some(url) if url.starts_with("https://") => Some(
            palisade_proto::events::Text::new(url.to_owned())
                .map_err(|_| "--release-notes-url is too long".to_owned())?,
        ),
        Some(_) => return Err("--release-notes-url must be an https URL".to_owned()),
    };
    let issued_at = now()?;
    let expires_at = after_days(issued_at, args.expires_days)?;
    let mut manifests = Vec::new();
    for arch in ARCHES {
        let path = args.dir.join(package_name(version, arch));
        let bytes = fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let package = PackageDigests::of(&bytes);
        manifests.push(UpdateManifest {
            manifest_version: args.manifest_version,
            version,
            channel: args.channel,
            arch,
            min_from_version,
            requires_reboot: args.requires_reboot,
            sha256: package.sha256,
            sha512: package.sha512,
            size: package.size,
            release_notes_url: release_notes_url.clone(),
            issued_at,
            expires_at,
        });
    }
    let signer_key = std::env::var(KEY_ENV)
        .map(Zeroizing::new)
        .map_err(|_| format!("set {KEY_ENV} to the base64 PKCS#8 update-signing key"))?;
    let der = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(signer_key.trim().as_bytes())
            .map_err(|_| format!("{KEY_ENV} is not standard base64"))?,
    );
    let mut signer = SoftwareSigner::new();
    let kid = signer
        .import_pkcs8(
            KeyPurpose::UpdateSigning,
            SignatureAlgorithm::EcdsaP384Sha384,
            &der,
        )
        .map_err(|e| format!("{KEY_ENV}: {e}"))?;
    for manifest in &manifests {
        let signed = SignedManifest::sign(manifest, &signer, &[kid])
            .and_then(|s| s.encode())
            .map_err(|e| format!("cannot sign: {e}"))?;
        let out = args.dir.join(manifest_name(version, manifest.arch));
        fs::write(&out, signed).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
        println!(
            "pal update: wrote {} (manifest version {}, signed by {kid}, expires {expires_at})",
            out.display(),
            args.manifest_version,
        );
    }
    Ok(())
}

/// Reads a DER or PEM `SubjectPublicKeyInfo`.
fn read_public_key(path: &Path) -> Result<PublicKey, String> {
    let bytes = fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let der = match std::str::from_utf8(&bytes) {
        Ok(text) if text.contains("-----BEGIN PUBLIC KEY-----") => {
            let body: String = text
                .lines()
                .skip_while(|l| !l.starts_with("-----BEGIN PUBLIC KEY-----"))
                .skip(1)
                .take_while(|l| !l.starts_with("-----END PUBLIC KEY-----"))
                .collect();
            base64::engine::general_purpose::STANDARD
                .decode(body.trim().as_bytes())
                .map_err(|_| format!("{}: bad PEM", path.display()))?
        }
        _ => bytes,
    };
    PublicKey::from_spki_der(&der).map_err(|e| format!("{}: {e}", path.display()))
}

pub(crate) fn trusted_root(key_paths: &[PathBuf], threshold: u8) -> Result<UpdateRoot, String> {
    let keys = key_paths
        .iter()
        .map(|p| read_public_key(p))
        .collect::<Result<Vec<_>, _>>()?;
    // The keys given stand in for the update root that a trust set's
    // pointer will name (#226); its version does not matter here.
    UpdateRoot::new(1, threshold, keys).map_err(|e| {
        format!(
            "--key/--threshold: {e} (P-384 keys, no duplicates, threshold 1 to the number of keys)"
        )
    })
}

fn verify(
    manifests: &[PathBuf],
    key_paths: &[PathBuf],
    threshold: u8,
    require_all: bool,
) -> Result<(), String> {
    let root = trusted_root(key_paths, threshold)?;
    let now = now()?;
    let mut failures = Vec::new();
    for path in manifests {
        if let Err(e) = verify_one(path, &root, now, require_all) {
            failures.push(format!("{}: {e}", path.display()));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

pub(crate) fn verified_manifest(
    path: &Path,
    root: &UpdateRoot,
    now: Timestamp,
) -> Result<UpdateManifest, String> {
    let envelope =
        crate::local_file::read_bounded(path, palisade_proto::update::MAX_MANIFEST_BYTES as u64)?;
    SignedManifest::decode(&envelope)
        .and_then(|signed| signed.verify(root, now, SkewTolerance::DEFAULT, None))
        .map_err(|e| e.to_string())
}

fn verify_one(
    path: &Path,
    root: &UpdateRoot,
    now: Timestamp,
    require_all: bool,
) -> Result<(), String> {
    let m = verified_manifest(path, root, now)?;
    println!(
        "manifest: Palisade {} {:?} ({:?}), manifest version {}, issued {}, expires {}",
        m.version, m.arch, m.channel, m.manifest_version, m.issued_at, m.expires_at
    );
    let name = package_name(m.version, m.arch);
    let package = path.parent().unwrap_or(Path::new(".")).join(&name);
    match fs::read(&package) {
        Ok(bytes) => {
            m.check_package(&PackageDigests::of(&bytes))
                .map_err(|e| format!("{name}: {e}"))?;
            println!("ok: {name} ({} bytes)", m.size);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !require_all => {
            println!("skipped: {name} (not downloaded)");
            Ok(())
        }
        Err(e) => Err(format!("{name}: {e}")),
    }
}

fn keygen(private: &Path, public: &Path, alg: SignatureAlgorithm) -> Result<(), String> {
    for path in [private, public] {
        if path.exists() {
            return Err(format!("{} exists; not overwriting it", path.display()));
        }
    }
    let (pkcs8, pair) = TufKeyPair::generate_with_pkcs8(alg).map_err(|e| e.to_string())?;
    let kid = pair.kid();
    let key = pair.public_key();
    let encoded = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&*pkcs8));
    write_new(private, encoded.as_bytes(), true)?;
    let b64 = base64::engine::general_purpose::STANDARD.encode(key.spki_der());
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
    for line in b64.as_bytes().chunks(64) {
        pem.push_str(&String::from_utf8_lossy(line));
        pem.push('\n');
    }
    pem.push_str("-----END PUBLIC KEY-----\n");
    write_new(public, pem.as_bytes(), false)?;
    println!(
        "pal update: key {kid} ({}); secret in {}, public key in {}",
        alg.label(),
        private.display(),
        public.display()
    );
    Ok(())
}

/// Creates a file that must not exist yet; a secret one is readable by its
/// owner only (`0600` on Unix, owner-only protected DACL on Windows).
fn write_new(path: &Path, bytes: &[u8], secret: bool) -> Result<(), String> {
    use std::io::Write as _;
    #[cfg(windows)]
    if secret {
        use palisade_fileid::file_security::{create_file_with_sddl, process_user_sid};
        let sid = process_user_sid().map_err(|e| {
            format!(
                "cannot determine process user SID for {}: {e}",
                path.display()
            )
        })?;
        let sddl = format!("O:{sid}D:P(A;;FA;;;{sid})");
        let mut file = create_file_with_sddl(path, &sddl)
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        return file
            .write_all(bytes)
            .map_err(|e| format!("cannot write {}: {e}", path.display()));
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    #[cfg(not(any(unix, windows)))]
    let _ = secret;
    options
        .open(path)
        .and_then(|mut f| f.write_all(bytes))
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}
