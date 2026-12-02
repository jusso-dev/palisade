//! Fuzzes HTTP `Authorization` / `Bearer` header parsing (#227).
//!
//! No input may panic. Any accepted header must be pure ASCII without control
//! characters, yield a valid non-empty token prefix/id, verify its own SHA-256
//! digest in constant time, and never expose the secret segment in `Debug`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use palisade_proto::secrets::token::ParsedToken;

fn check_header(header: &str) {
    if let Ok(parsed) = ParsedToken::parse_authorization_header(header) {
        assert!(header.is_ascii());
        assert!(!header.bytes().any(|b| b.is_ascii_control() || b == b'\t'));
        assert!(!parsed.env().is_empty());
        assert_eq!(parsed.id().len(), palisade_proto::secrets::token::ID_LEN);
        let hash = parsed.sha256_hash();
        assert!(parsed.verify_hash(&hash));

        // Extract the token after the Bearer scheme and ensure Debug never
        // prints the secret portion.
        let dbg = format!("{parsed:?}");
        assert!(dbg.contains("[REDACTED]"));
        if let Some(token) = header
            .trim_matches(' ')
            .get(6..)
            .map(|rest| rest.trim_start_matches(' '))
            && let Some(secret) = token.strip_prefix(parsed.prefix())
        {
            assert!(!dbg.contains(secret));
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    check_header(text);
    // Also exercise the Bearer-prefixed form so mutations on raw tokens reach
    // the inner token validator quickly.
    let mut prefixed = String::with_capacity(7 + text.len());
    prefixed.push_str("Bearer ");
    prefixed.push_str(text);
    check_header(&prefixed);
});
