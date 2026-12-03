use palisade_proto::events::Timestamp;

pub(super) const LAST_GOOD_PACKAGE: &[u8] = b"known good MSI fixture";
pub(super) const CANDIDATE_PACKAGE: &[u8] = &[0x5A; 1024];

pub(super) fn write_source(
    dir: &std::path::Path,
    current: Timestamp,
) -> palisade_proto::pki::UpdateRootPointer {
    use palisade_proto::pki::{
        KeyPurpose, SignatureAlgorithm, Signer as _, SoftwareSigner, UpdateRootPointer,
    };
    use palisade_proto::update::{
        Arch, Channel, PackageDigests, SignedManifest, UpdateManifest, UpdateRoot,
    };

    let mut signer = SoftwareSigner::new();
    let kid = signer
        .generate(
            KeyPurpose::UpdateSigning,
            SignatureAlgorithm::EcdsaP384Sha384,
        )
        .unwrap();
    let root = UpdateRoot::new(1, 1, vec![signer.public_key(&kid).unwrap()]).unwrap();
    let root_bytes = root.encode().unwrap();
    let root_hash = palisade_proto::comms::repo::content_sha256(&root_bytes);
    let ptr = UpdateRootPointer {
        version: 1,
        sha256: root_hash,
    };
    std::fs::write(dir.join("root.json"), &root_bytes).unwrap();

    let digests = PackageDigests::of(CANDIDATE_PACKAGE);
    let issued_at = Timestamp::from_unix_micros(current.unix_micros() - 3_600_000_000).unwrap();
    let expires_at =
        Timestamp::from_unix_micros(current.unix_micros() + 30 * 86_400 * 1_000_000).unwrap();
    let manifest = UpdateManifest {
        manifest_version: 1,
        version: "0.2.0".parse().unwrap(),
        channel: Channel::Stable,
        arch: Arch::X86_64,
        min_from_version: "0.1.0".parse().unwrap(),
        requires_reboot: false,
        size: digests.size,
        sha256: digests.sha256,
        sha512: digests.sha512,
        issued_at,
        expires_at,
        release_notes_url: None,
    };
    let candidate = SignedManifest::sign(&manifest, &signer, std::slice::from_ref(&kid))
        .unwrap()
        .encode()
        .unwrap();
    let good = PackageDigests::of(LAST_GOOD_PACKAGE);
    let previous = SignedManifest::sign(
        &UpdateManifest {
            version: "0.1.0".parse().unwrap(),
            size: good.size,
            sha256: good.sha256,
            sha512: good.sha512,
            ..manifest.clone()
        },
        &signer,
        &[kid],
    )
    .unwrap()
    .encode()
    .unwrap();
    std::fs::write(dir.join("previous.json"), &previous).unwrap();
    std::fs::write(dir.join("previous.msi"), LAST_GOOD_PACKAGE).unwrap();
    std::fs::write(dir.join("candidate.json"), &candidate).unwrap();
    std::fs::write(dir.join("candidate.msi"), CANDIDATE_PACKAGE).unwrap();
    let settings = format!(
        r#"root = "root.json"
root_version = 1
root_sha256 = "{root_hash}"

[[release]]
manifest = "previous.json"
manifest_sha256 = "{}"
package = "previous.msi"

[[release]]
manifest = "candidate.json"
manifest_sha256 = "{}"
package = "candidate.msi"
"#,
        palisade_proto::comms::repo::content_sha256(&previous),
        palisade_proto::comms::repo::content_sha256(&candidate)
    );
    std::fs::write(dir.join("updates.toml"), settings).unwrap();
    ptr
}
