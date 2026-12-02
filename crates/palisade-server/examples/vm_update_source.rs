//! Release inputs for the opt-in installed update trials. The test signing key
//! exists only in this process. The dev server and service open the normal
//! pinned root, signed manifest and Authenticode-verified MSI.

use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use palisade_proto::pki::{
    Clock, KeyPurpose, SignatureAlgorithm, Signer, SoftwareSigner, SystemClock,
};
use palisade_proto::update::{
    AgentVersion, Arch, Channel, PackageDigests, SignedManifest, UpdateManifest, UpdateRoot,
};

fn main() -> Result<(), Box<dyn Error>> {
    let args = std::env::args_os()
        .skip(1)
        .map(PathBuf::from)
        .collect::<Vec<_>>();
    let [current, next, dir] = args.as_slice() else {
        return Err("expected N.msi N+1.msi output-directory".into());
    };
    stage(dir, current, next)
}

fn version(path: &Path) -> Result<AgentVersion, Box<dyn Error>> {
    let suffix = match Arch::current() {
        Some(Arch::X86_64) => "-x64.msi",
        Some(Arch::Aarch64) => "-arm64.msi",
        None => return Err("unsupported trial architecture".into()),
    };
    Ok(path
        .file_name()
        .and_then(|p| p.to_str())
        .and_then(|p| p.strip_prefix("Palisade-"))
        .and_then(|p| p.strip_suffix(suffix))
        .ok_or("expected Palisade-<version>-<host architecture>.msi")?
        .parse()?)
}

fn stage(dir: &Path, current: &Path, next: &Path) -> Result<(), Box<dyn Error>> {
    let from = version(current)?;
    if version(next)? <= from {
        return Err("expected a newer release for N+1".into());
    }
    fs::create_dir(dir)?;
    let mut signer = SoftwareSigner::new();
    let key = signer.generate(
        KeyPurpose::UpdateSigning,
        SignatureAlgorithm::EcdsaP384Sha384,
    )?;
    let root = UpdateRoot::new(
        1,
        1,
        vec![signer.public_key(&key).ok_or("missing public test key")?],
    )?;
    let mut source = format!(
        "root = 'update-root.json'\nroot_version = 1\nroot_sha256 = '{}'\n",
        root.pointer()?.sha256
    );
    fs::write(dir.join("update-root.json"), root.encode()?)?;
    let issued_at = SystemClock.now();
    let expires_at = palisade_proto::events::Timestamp::from_unix_micros(
        issued_at.unix_micros() + 86_400_000_000,
    )
    .ok_or("invalid release expiry")?;
    for (manifest_version, package) in [(1, current), (2, next)] {
        let version = version(package)?;
        let package_name = format!("package-{manifest_version}.msi");
        let package_path = dir.join(&package_name);
        fs::copy(package, &package_path)?;
        let digests = PackageDigests::of(&fs::read(package_path)?);
        let manifest = UpdateManifest {
            version,
            manifest_version,
            issued_at,
            expires_at,
            arch: Arch::current().ok_or("unsupported trial architecture")?,
            channel: Channel::Stable,
            min_from_version: from,
            requires_reboot: false,
            sha256: digests.sha256,
            sha512: digests.sha512,
            size: digests.size,
            release_notes_url: None,
        };
        let bytes = SignedManifest::sign(&manifest, &signer, &[key])?.encode()?;
        let name = format!("{version}-manifest.json");
        fs::write(dir.join(&name), &bytes)?;
        writeln!(
            source,
            "[[release]]\nmanifest = '{name}'\nmanifest_sha256 = '{}'\npackage = '{package_name}'",
            PackageDigests::of(&bytes).sha256
        )?;
    }
    fs::write(dir.join("updates.toml"), source)?;
    Ok(())
}
