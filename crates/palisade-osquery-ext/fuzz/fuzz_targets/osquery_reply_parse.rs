//! Fuzzes the osquery extension's agent reply parser (#371): raw reply
//! frames for every read-only request, and the table generators fed with
//! the same bytes as the agent's reply. No input may panic, every accepted
//! frame is canonical, and every generated cell stays bounded and free of
//! control characters.
#![no_main]

use libfuzzer_sys::fuzz_target;
use palisade_osquery_ext::ipc::{ReadRequest, Transport, parse_reply};
use palisade_osquery_ext::tables::{self, MAX_CELL_BYTES, MAX_ROWS};
use palisade_proto::local::Reply;

/// Answers every request with the fuzz input.
struct Fixed<'a>(&'a [u8]);

impl Transport for Fixed<'_> {
    fn round_trip(&mut self, _: &[u8]) -> std::io::Result<Vec<u8>> {
        Ok(self.0.to_vec())
    }
}

fuzz_target!(|data: &[u8]| {
    let requests = [
        ReadRequest::Status,
        ReadRequest::Subsystems,
        ReadRequest::PolicyShow { rules: true },
        ReadRequest::EventsTail {
            outcome: String::new(),
            limit: 1000,
        },
        ReadRequest::Identity {
            path: "C:\\a.exe".into(),
        },
        ReadRequest::RulesCounters,
    ];
    for req in &requests {
        if parse_reply(data, req).is_ok() {
            let reply = Reply::decode_frame(data, &req.to_request()).expect("accepted frame");
            assert_eq!(reply.encode_frame().expect("re-encodes"), data);
        }
    }
    let constraints = [("path".to_owned(), "C:\\a.exe".to_owned())];
    for table in tables::TABLES {
        if let Ok(rows) = tables::generate(&mut Fixed(data), table, &constraints) {
            assert!(rows.len() <= MAX_ROWS);
            for cell in rows.iter().flat_map(|r| r.values()) {
                assert!(cell.len() <= MAX_CELL_BYTES);
                assert!(!cell.chars().any(char::is_control));
            }
        }
    }
});
