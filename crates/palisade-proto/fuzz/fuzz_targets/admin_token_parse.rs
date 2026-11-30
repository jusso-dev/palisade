//! Fuzzes the admin API token and HTTP `Authorization` header parsers
//! (#227). No input may panic. Any parsed token must preserve its prefix
//! invariant and never leak its secret into `Debug` output.
#![no_main]

use libfuzzer_sys::fuzz_target;
use palisade_proto::secrets::token::ParsedToken;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(parsed) = ParsedToken::parse(text) {
        assert!(text.starts_with(parsed.prefix()));
        let _ = parsed.sha256_hash();
        let dbg = format!("{parsed:?}");
        if let Some(secret) = text.strip_prefix(parsed.prefix()) {
            assert!(!dbg.contains(secret));
        }
    }
    if let Ok(parsed) = ParsedToken::parse_authorization_header(text) {
        assert!(!parsed.id().is_empty());
        let _ = parsed.sha256_hash();
    }
});
