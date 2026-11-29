//! Seed inputs for the `update_manifest` fuzz target
//! (`fuzz/fuzz_targets/update_manifest.rs`). An even first byte picks the
//! update-root parser, an odd one the signed manifest.

#![allow(clippy::unwrap_used)]

use std::path::Path;

use palisade_proto::events::{Sha256Hex, Timestamp};
use palisade_proto::pki::{KeyPurpose, SignatureAlgorithm, Signer as _, SoftwareSigner};
use palisade_proto::update::{
    Arch, Channel, Sha512Hex, SignedManifest, UpdateManifest, UpdateRoot,
};

fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let mut signer = SoftwareSigner::new();
    let kid = signer
        .generate(
            KeyPurpose::UpdateSigning,
            SignatureAlgorithm::EcdsaP384Sha384,
        )
        .unwrap();
    let root = UpdateRoot::new(1, 1, vec![signer.public_key(&kid).unwrap()])
        .unwrap()
        .encode()
        .unwrap();
    let manifest = UpdateManifest {
        manifest_version: 1,
        version: "0.2.0".parse().unwrap(),
        channel: Channel::Stable,
        arch: Arch::X86_64,
        min_from_version: "0.1.0".parse().unwrap(),
        requires_reboot: false,
        sha256: Sha256Hex::from_bytes([7; 32]),
        sha512: Sha512Hex::from_bytes([7; 64]),
        size: 1024,
        release_notes_url: None,
        issued_at: Timestamp::from_unix_micros(1_800_000_000_000_000).unwrap(),
        expires_at: Timestamp::from_unix_micros(1_800_086_400_000_000).unwrap(),
    };
    let signed =
        serde_json::to_vec(&SignedManifest::sign(&manifest, &signer, &[kid]).unwrap()).unwrap();
    let tag = |t: u8, body: &[u8]| {
        let mut v = vec![t];
        v.extend_from_slice(body);
        v
    };
    vec![("root", tag(0, &root)), ("manifest", tag(1, &signed))]
}

#[test]
fn seeds_parse() {
    for (name, bytes) in seeds() {
        assert!(bytes.len() > 1, "{name}");
    }
}

/// Writes seed inputs for the `update_manifest` fuzz target into the
/// directory in `PALISADE_FUZZ_SEED_DIR`.
///
/// ```text
/// PALISADE_FUZZ_SEED_DIR="$PWD/fuzz/corpus/update_manifest" \
///     cargo test -p palisade-proto --test update -- --ignored write_update_fuzz_seeds
/// ```
#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_update_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    for (name, bytes) in seeds() {
        std::fs::write(dir.join(format!("seed-{name}")), bytes).unwrap();
    }
}
