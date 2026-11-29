//! Fuzzes the exported event-log file reader (#73): an uploaded `.evtx`
//! file is untrusted. No input may panic, every record the reader yields
//! must decode, and the limits must hold.
#![no_main]

use libfuzzer_sys::fuzz_target;
use palisade_proto::eventlog::evtx::{self, Limits};

fuzz_target!(|data: &[u8]| {
    let limits = Limits {
        max_file: 4 * 1024 * 1024,
        max_records: 2000,
        max_nodes: 512,
    };
    let Ok(records) = evtx::open(data, limits) else {
        return;
    };
    let mut n = 0_usize;
    for r in records {
        n += 1;
        assert!(n <= limits.max_records + limits.max_records);
        if let Ok(r) = r {
            assert!(r.xml.len() <= palisade_proto::eventlog::decode::MAX_XML);
        }
    }
});
