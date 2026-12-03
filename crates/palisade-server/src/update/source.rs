//! Operator-selected release files for the loopback development server.

use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use palisade_proto::events::{Sha256Hex, Timestamp};
use palisade_proto::pki::UpdateRootPointer;
use palisade_proto::update::{MAX_MANIFEST_BYTES, MAX_PACKAGE, MAX_ROOT_BYTES};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use super::MemoryUpdateStore;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    root: PathBuf,
    root_version: u64,
    root_sha256: Sha256Hex,
    release: Vec<Release>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    manifest: PathBuf,
    manifest_sha256: Sha256Hex,
    package: PathBuf,
}

fn read(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let metadata = file.metadata().map_err(|e| e.to_string())?;
    if !metadata.is_file() || metadata.len() > limit {
        return Err(format!(
            "{} must be a file of at most {limit} bytes",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if bytes.len() as u64 > limit {
        return Err(format!("{} exceeds {limit} bytes", path.display()));
    }
    Ok(bytes)
}

pub(crate) fn load(
    store: &MemoryUpdateStore,
    path: &Path,
    now: Timestamp,
) -> Result<UpdateRootPointer, String> {
    let bytes = read(path, 1024 * 1024)?;
    let source: Source = toml::from_str(std::str::from_utf8(&bytes).map_err(|e| e.to_string())?)
        .map_err(|e| format!("invalid update source {}: {e}", path.display()))?;
    let dir = path.parent().unwrap_or(Path::new("."));
    let pointer = UpdateRootPointer {
        version: source.root_version,
        sha256: source.root_sha256,
    };
    store
        .set_root(
            read(&dir.join(source.root), MAX_ROOT_BYTES as u64)?,
            &pointer,
        )
        .map_err(|e| e.to_string())?;
    for release in source.release {
        if let Err(error) = release.publish(store, dir, now) {
            tracing::error!(event = "update.release_rejected", manifest = %release.manifest.display(), %error, "staged release excluded");
        }
    }
    Ok(pointer)
}

impl Release {
    fn publish(&self, store: &MemoryUpdateStore, dir: &Path, now: Timestamp) -> Result<(), String> {
        let manifest = read(&dir.join(&self.manifest), MAX_MANIFEST_BYTES as u64)?;
        if Sha256Hex::from_bytes(Sha256::digest(&manifest).into()) != self.manifest_sha256 {
            return Err("signed manifest differs from operator pin".into());
        }
        let package = read(&dir.join(&self.package), MAX_PACKAGE)?;
        store
            .publish_release(manifest, package, now)
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}
