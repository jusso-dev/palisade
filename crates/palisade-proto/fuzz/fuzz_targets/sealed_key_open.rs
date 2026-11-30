//! Fuzzes the sealed-key file format (`PLSK`, #224/#227) and row-level
//! envelope-encrypted field format (`PLEF`, #227). No input may panic.
//! Valid headers must round-trip cleanly, valid `PLEF` records must
//! re-encode identically, and no arbitrary input may decrypt under a fresh
//! KEK or passphrase.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use palisade_proto::events::TenantId;
use palisade_proto::pki::sealed_key::{self, HEADER_LEN, MIN_ITERATIONS};
use palisade_proto::secrets::envelope::{
    EncryptedField, KekId, RowContext, SoftwareKekProvider,
};

fn provider() -> &'static SoftwareKekProvider {
    static PROVIDER: OnceLock<SoftwareKekProvider> = OnceLock::new();
    PROVIDER.get_or_init(|| {
        SoftwareKekProvider::generate(KekId::new("fuzz-kek-v1").unwrap()).unwrap()
    })
}

fuzz_target!(|data: &[u8]| {
    if let Ok(header) = sealed_key::decode_header(data) {
        assert_eq!(header.encode().as_slice(), &data[..HEADER_LEN]);
        if header.iterations == MIN_ITERATIONS {
            assert!(
                sealed_key::open_pkcs8(data, b"fuzz-passphrase-never-matches").is_err(),
                "a fuzz input opened under a random passphrase"
            );
        }
    }

    if let Ok(field) = EncryptedField::decode(data) {
        assert_eq!(field.encode(), data);
        let mut tb = [0x5au8; 16];
        tb[6] = 0x7a;
        tb[8] = 0x9a;
        let ctx = RowContext {
            tenant_id: TenantId(palisade_proto::events::Uuid7::from_bytes(tb).unwrap()),
            table: "fuzz_table",
            column: "fuzz_secret",
            row_id: "fuzz-row-1",
        };
        assert!(
            field.open(&ctx, provider()).is_err(),
            "a fuzz input opened under a fresh KEK"
        );
    }
});
