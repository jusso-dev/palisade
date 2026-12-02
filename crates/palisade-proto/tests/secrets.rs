//! Integration tests and fuzz-corpus seed writers for sealed keys, envelope
//! encryption and admin API tokens (#224, #227).

use std::path::Path;

use palisade_proto::events::TenantId;
use palisade_proto::pki::{FileSigner, KeyPurpose, SignatureAlgorithm, Signer};
use palisade_proto::secrets::envelope::{EncryptedField, KekId, RowContext, SoftwareKekProvider};
use palisade_proto::secrets::token::{GeneratedToken, ParsedToken};

/// Writes seed inputs for `sealed_key_open`.
///
/// ```text
/// PALISADE_FUZZ_SEED_DIR="$PWD/fuzz/corpus/sealed_key_open" \
///     cargo test -p palisade-proto --test secrets -- --ignored write_sealed_key_fuzz_seeds
/// ```
#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_sealed_key_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    let write = |name: &str, bytes: &[u8]| {
        std::fs::write(dir.join(format!("seed-{name}")), bytes).unwrap();
    };

    let mut signer = FileSigner::new();
    let (_kid, sealed) = signer
        .generate_sealed(
            KeyPurpose::PolicySigning,
            SignatureAlgorithm::Ed25519,
            b"seed-passphrase-test-only",
        )
        .unwrap();
    write("sealed-key", &sealed);
    write("sealed-key-truncated", &sealed[..sealed.len() - 1]);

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
    let field = EncryptedField::seal(&ctx, b"seed-secret", &provider).unwrap();
    let encoded = field.encode();
    write("envelope-field", &encoded);
    write("envelope-field-truncated", &encoded[..encoded.len() - 1]);
}

/// Writes seed inputs for `admin_token_parse`.
///
/// ```text
/// PALISADE_FUZZ_SEED_DIR="$PWD/fuzz/corpus/admin_token_parse" \
///     cargo test -p palisade-proto --test secrets -- --ignored write_admin_token_fuzz_seeds
/// ```
#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_admin_token_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    let write = |name: &str, text: &str| {
        std::fs::write(dir.join(format!("seed-{name}")), text.as_bytes()).unwrap();
    };

    let generated = GeneratedToken::generate("prod").unwrap();
    let raw = generated.expose_secret();
    write("raw-token", raw);
    write("bearer-header", &format!("Bearer {raw}"));
    write("lower-bearer", &format!("bearer  {raw} "));
    write("bad-scheme", &format!("Basic {raw}"));
    write("short-secret", "pal_dev_12345678_short");
}

/// Writes seed inputs for `authorization_header_parse`.
///
/// ```text
/// PALISADE_FUZZ_SEED_DIR="$PWD/fuzz/corpus/authorization_header_parse" \
///     cargo test -p palisade-proto --test secrets -- --ignored write_authorization_header_fuzz_seeds
/// ```
#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_authorization_header_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    let write = |name: &str, text: &str| {
        std::fs::write(dir.join(format!("seed-{name}")), text.as_bytes()).unwrap();
    };

    let generated = GeneratedToken::generate("prod").unwrap();
    let raw = generated.expose_secret();
    write("valid-bearer", &format!("Bearer {raw}"));
    write("mixed-case-bearer", &format!("  bEaReR   {raw}  "));
    write("basic-scheme", &format!("Basic {raw}"));
    write("crlf-injection", &format!("Bearer {raw}\r\nX-Injected: 1"));
    write("tab-separator", &format!("Bearer\t{raw}"));
    write("trailing-arg", &format!("Bearer {raw} extra"));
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
    assert_eq!(opened_kid, kid);
    assert_eq!(opened.purpose(&kid), Some(KeyPurpose::PolicySigning));

    let tok = GeneratedToken::generate("test").unwrap();
    let header = format!("Bearer {}", tok.expose_secret());
    let parsed = ParsedToken::parse_authorization_header(&header).unwrap();
    assert!(parsed.verify_hash(&tok.hash));
}
