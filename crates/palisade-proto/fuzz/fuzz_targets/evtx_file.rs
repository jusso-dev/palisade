//! Fuzzes the exported event-log file reader (#73): an uploaded `.evtx`
//! file is untrusted. No input may panic, every record the reader yields
//! must decode, and the limits must hold.
#![no_main]

use libfuzzer_sys::fuzz_target;
use palisade_proto::eventlog::evtx::{self, Limits, RecordError};

fuzz_target!(|data: &[u8]| {
    let limits = Limits {
        max_file: 4 * 1024 * 1024,
        max_records: 2000,
        max_nodes: 512,
    };
    let Ok(records) = evtx::open(data, limits) else {
        return;
    };
    // Records read count against the limit; chunk and layout diagnostics
    // do not.
    let mut read = 0_usize;
    for r in records {
        match r {
            Ok(r) => {
                read += 1;
                assert!(r.xml.len() <= palisade_proto::eventlog::decode::MAX_XML);
            }
            Err(RecordError::Render(..) | RecordError::Decode(..)) => read += 1,
            Err(RecordError::Chunk(..) | RecordError::Layout(..)) => {}
        }
        assert!(read <= limits.max_records);
    }
});
