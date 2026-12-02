//! Fuzzes the versioned local IPC frame decoders (`\\.\pipe\palisade.agent.v1`,
//! #56, #220): raw request payloads, length-prefixed request frames, and
//! per-verb reply payloads. No input may panic, and every accepted request or
//! reply must re-encode to the exact input bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use palisade_proto::local::{IpcTamperLevel, Reply, Request, UnlockOperation};

fuzz_target!(|data: &[u8]| {
    if let Ok(req) = Request::decode(data) {
        let encoded = req.encode().expect("decoded request must re-encode");
        assert_eq!(encoded, data);
        let frame = req.encode_frame().expect("decoded request must frame");
        assert_eq!(Request::decode_frame(&frame), Ok(req));
    }

    if let Ok(req) = Request::decode_frame(data) {
        let frame = req.encode_frame().expect("framed request must re-encode");
        assert_eq!(frame, data);
    }

    let probes = [
        Request::Status,
        Request::Subsystems,
        Request::ConfigShow,
        Request::Unlock {
            operation: UnlockOperation::Stop,
            token: "SEED".into(),
        },
        Request::SetTamperLevel {
            level: IpcTamperLevel::Moderate,
            reason: "seed".into(),
        },
        Request::CollectDiagnostics,
    ];
    for req in &probes {
        if let Some(reply) = Reply::from_payload(data, req) {
            let payload = reply.payload().expect("decoded reply must re-encode");
            assert_eq!(payload, data);
        }
        if let Some(reply) = Reply::decode_frame(data, req) {
            let frame = reply.encode_frame().expect("framed reply must re-encode");
            assert_eq!(frame, data);
        }
    }
});
