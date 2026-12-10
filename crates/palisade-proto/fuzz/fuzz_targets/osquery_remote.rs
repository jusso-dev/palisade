//! Fuzzes the osquery remote TLS API body parsers (#370): enrolment,
//! node-key, distributed write and logger payloads from external `osqueryd`
//! nodes are untrusted. The first byte picks the parser. No input may panic,
//! and every accepted payload must respect the limits.
#![no_main]

use libfuzzer_sys::fuzz_target;
use palisade_proto::discovery::osquery_remote::{
    MAX_NODE_KEY_CHARS, WireLimits, parse_distributed_write, parse_enroll, parse_logger,
    parse_node_key,
};

fuzz_target!(|data: &[u8]| {
    let Some((&pick, body)) = data.split_first() else {
        return;
    };
    let limits = WireLimits {
        max_bytes: 1 << 16,
        max_queries: 8,
        max_rows: 64,
        max_columns: 16,
        max_value_chars: 256,
        max_records: 64,
    };
    match pick % 4 {
        0 => {
            if let Ok(e) = parse_enroll(body, &limits) {
                assert!(!e.enroll_secret.is_empty());
            }
        }
        1 => {
            if let Ok(k) = parse_node_key(body, &limits) {
                assert!(!k.is_empty() && k.chars().count() <= MAX_NODE_KEY_CHARS);
            }
        }
        2 => {
            if let Ok(w) = parse_distributed_write(body, &limits) {
                assert!(w.results.len() <= limits.max_queries);
                for r in w.results.values() {
                    assert!(r.rows.len() <= limits.max_rows);
                    for row in &r.rows {
                        assert!(row.len() <= limits.max_columns);
                        assert!(row.values().all(|v| v.chars().count() <= limits.max_value_chars));
                    }
                }
            }
        }
        _ => {
            if let Ok(p) = parse_logger(body, &limits) {
                assert!(p.records.len() <= limits.max_records);
            }
        }
    }
});
