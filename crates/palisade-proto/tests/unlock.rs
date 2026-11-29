//! Seed inputs for the `unlock_token_decode` fuzz target
//! (`fuzz/fuzz_targets/unlock_token_decode.rs`).

#![allow(clippy::unwrap_used)]

use std::path::Path;

use palisade_proto::events::{HostId, TenantId, Timestamp, Uuid7};
use palisade_proto::pki::unlock::{Claims, Operation, Operations, UnlockToken};
use palisade_proto::pki::{KeyPurpose, SignatureAlgorithm, SoftwareSigner};

fn uuid(n: u8) -> Uuid7 {
    let mut b = [n; 16];
    b[6] = 0x70 | (n & 0x0f);
    b[8] = 0x80 | (n & 0x3f);
    Uuid7::from_bytes(b).unwrap()
}

/// Writes seed tokens into `PALISADE_FUZZ_SEED_DIR`:
///
/// ```text
///     PALISADE_FUZZ_SEED_DIR=/tmp/seeds \
///     cargo test -p palisade-proto --test unlock -- --ignored write_unlock_fuzz_seeds
/// ```
#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_unlock_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    let write = |name: &str, bytes: &[u8]| {
        std::fs::write(dir.join(format!("seed-{name}")), bytes).unwrap();
    };
    let mut signer = SoftwareSigner::new();
    let now = 1_795_000_000_000_000;
    for (name, alg) in [
        ("ed25519", SignatureAlgorithm::Ed25519),
        ("p384", SignatureAlgorithm::EcdsaP384Sha384),
    ] {
        let kid = signer.generate(KeyPurpose::UnlockToken, alg).unwrap();
        let claims = Claims {
            kid,
            device: HostId(uuid(1)),
            tenant: TenantId(uuid(2)),
            ops: Operations::new(&[Operation::Stop, Operation::Uninstall]).unwrap(),
            not_before: Timestamp::from_unix_micros(now).unwrap(),
            expires: Timestamp::from_unix_micros(now + 4 * 3_600_000_000).unwrap(),
            nonce: [7; 16],
            issuer: uuid(3),
            reason: "replace the disk".to_owned(),
            ticket: Some("CHG-1".to_owned()),
            single_use: true,
        };
        let token = UnlockToken::sign(claims, &signer).unwrap();
        let bytes = token.encode();
        write(&format!("{name}-binary"), &bytes);
        write(&format!("{name}-text"), token.to_text().as_bytes());
        write(&format!("{name}-truncated"), &bytes[..bytes.len() - 1]);
    }
    write("empty", b"");
}
