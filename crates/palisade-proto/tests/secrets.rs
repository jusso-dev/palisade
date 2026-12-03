//! Integration tests and fuzz-corpus seed writers for sealed keys, envelope encryption and tokens (#224, #227).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use palisade_proto::events::TenantId;
use palisade_proto::pki::{FileSigner, KeyPurpose, SignatureAlgorithm, Signer};
use palisade_proto::secrets::envelope::{EncryptedField, KekId, RowContext, SoftwareKekProvider};
use palisade_proto::secrets::token::{GeneratedToken, ParsedToken};

fn write_seeds(items: &[(&str, &[u8])]) {
    let dir = PathBuf::from(
        std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR"),
    );
    std::fs::create_dir_all(&dir).unwrap();
    for (name, bytes) in items {
        std::fs::write(dir.join(format!("seed-{name}")), bytes).unwrap();
    }
}

#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_sealed_key_fuzz_seeds() {
    let mut signer = FileSigner::new();
    let (_, sealed) = signer
        .generate_sealed(
            KeyPurpose::PolicySigning,
            SignatureAlgorithm::Ed25519,
            b"seed-passphrase-test-only",
        )
        .unwrap();
    let provider = SoftwareKekProvider::generate(KekId::new("seed-kek-1").unwrap()).unwrap();
    let mut tb = [1u8; 16];
    tb[6] = 0x71;
    tb[8] = 0x81;
    let ctx = RowContext {
        tenant_id: TenantId(palisade_proto::events::Uuid7::from_bytes(tb).unwrap()),
        table: "webhook_endpoint",
        column: "signing_secret",
        row_id: "row-1",
    };
    let encoded = EncryptedField::seal(&ctx, b"seed-secret", &provider)
        .unwrap()
        .encode();
    write_seeds(&[
        ("sealed-key", &sealed),
        ("sealed-key-truncated", &sealed[..sealed.len() - 1]),
        ("envelope-field", &encoded),
        ("envelope-field-truncated", &encoded[..encoded.len() - 1]),
    ]);
}

#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_admin_token_fuzz_seeds() {
    let g = GeneratedToken::generate("prod").unwrap();
    let raw = g.expose_secret();
    let (b, l, s) = (
        format!("Bearer {raw}"),
        format!("bearer  {raw} "),
        format!("Basic {raw}"),
    );
    write_seeds(&[
        ("raw-token", raw.as_bytes()),
        ("bearer-header", b.as_bytes()),
        ("lower-bearer", l.as_bytes()),
        ("bad-scheme", s.as_bytes()),
        ("short-secret", b"pal_dev_12345678_short"),
    ]);
}

#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_authorization_header_fuzz_seeds() {
    let g = GeneratedToken::generate("prod").unwrap();
    let raw = g.expose_secret();
    let samples = [
        ("valid-bearer", format!("Bearer {raw}")),
        ("mixed-case-bearer", format!("  bEaReR   {raw}  ")),
        ("basic-scheme", format!("Basic {raw}")),
        ("crlf-injection", format!("Bearer {raw}\r\nX-Injected: 1")),
        ("tab-separator", format!("Bearer\t{raw}")),
        ("trailing-arg", format!("Bearer {raw} extra")),
    ];
    let refs: Vec<_> = samples.iter().map(|(n, s)| (*n, s.as_bytes())).collect();
    write_seeds(&refs);
}

#[test]
fn sealed_key_file_signer_and_token_public_api_round_trip() {
    let mut signer = FileSigner::new();
    let (kid, sealed) = signer
        .generate_sealed(
            KeyPurpose::PolicySigning,
            SignatureAlgorithm::Ed25519,
            b"integration-passphrase",
        )
        .unwrap();
    let (opened, opened_kid) = FileSigner::open_bytes(&sealed, b"integration-passphrase").unwrap();
    assert_eq!(
        (opened_kid, opened.purpose(&kid)),
        (kid, Some(KeyPurpose::PolicySigning))
    );

    let tok = GeneratedToken::generate("test").unwrap();
    let hdr = format!("Bearer {}", tok.expose_secret());
    let parsed = ParsedToken::parse_authorization_header(&hdr).unwrap();
    assert!(parsed.verify_hash(&tok.hash));
}
