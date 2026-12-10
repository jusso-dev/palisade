//! Fuzzes the office suite macro normaliser and content evaluation (#101).
//! Macro text comes from documents, so it is untrusted: normalising must not
//! panic, must stay bounded, must be lowercase, and evaluating it against the
//! built-in macro pack must not panic.
#![no_main]

use libfuzzer_sys::fuzz_target;
use palisade_policy::scripts::office_macro::{
    MAX_MACRO_NORMALIZE_BYTES, builtin_office_macro_pack, evaluate_macro_content,
    normalize_vba_content,
};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let norm = normalize_vba_content(text);
    assert_eq!(norm.to_lowercase(), norm);
    // Each input byte can grow to at most a quoted character plus case folding.
    assert!(norm.len() <= MAX_MACRO_NORMALIZE_BYTES.saturating_mul(4) + 8);
    let _ = evaluate_macro_content("Office_VBA", text, &builtin_office_macro_pack().rules);
});
