//! Fuzzes the discovery importers (#73): CSV exports, osquery results and
//! offline scans are untrusted uploads. The first byte picks the importer.
//! No input may panic, every kept item must have a SHA-256 key, and the
//! limits must hold.
#![no_main]

use libfuzzer_sys::fuzz_target;
use palisade_proto::discovery::{Limits, Outcome, csv, osquery, scan};

fn check(out: &Outcome, limits: &Limits) {
    assert!(out.items.len() <= limits.max_items);
    assert!(out.rejected.len() <= limits.max_rejected_listed);
    assert!(out.rejected.len() as u64 <= out.rejected_total);
    assert!(out.items.iter().all(|i| i.key().is_some()));
}

fuzz_target!(|data: &[u8]| {
    let Some((&pick, body)) = data.split_first() else {
        return;
    };
    let limits = Limits {
        max_bytes: 1 << 20,
        max_items: 64,
        max_rejected_listed: 8,
    };
    match pick % 3 {
        0 => {
            if let Ok(out) = csv::import(body, &csv::Profile::builtin(), limits) {
                check(&out, &limits);
            }
        }
        1 => {
            if let Ok(out) = osquery::import(body, Some("fuzz"), limits) {
                check(&out, &limits);
            }
        }
        _ => {
            if let Ok(s) = scan::import(body, limits) {
                check(&s.outcome, &limits);
            }
        }
    }
});
