//! Fuzzes the agent-server message parsers (#223, #62): the server parses
//! enrolment and check-in requests from the network, and the agent parses
//! check-in and enrolment replies, HTTP response heads and its proxy's
//! `CONNECT` reply; the server reads event batches and the agent their
//! acknowledgements. No input
//! may panic, an accepted proxy reply's head must lie inside the input, and
//! an enrolment request only opens when its proof of possession verifies.
//! The file repository messages (#64) are parsed by both sides: an accepted
//! identity never carries a per-device member.
#![no_main]

use libfuzzer_sys::fuzz_target;
use palisade_proto::comms::inventory::{InventoryBatch, InventoryReply};
use palisade_proto::comms::repo::{
    ChunkReply, FileChunk, FileRefused, HaveIdentities, HaveReply, IdentityUnavailable,
    PER_DEVICE_KEYS, UploadIdentities, UploadReply,
};
use palisade_proto::comms::{
    self, CheckIn, CheckInResponse, EnrolRequest, EnrolResponse, RenewRequest, RenewResponse,
    ingest, proxy,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(request) = palisade_proto::local::Request::decode(data) {
        if let Ok(encoded) = request.encode() {
            assert_eq!(data, encoded);
        }
    }
    let _ = palisade_proto::comms::compression::decode(data, 65_536);
    let Some((&which, rest)) = data.split_first() else {
        return;
    };
    match which % 10 {
        0 => {
            if let Ok(reply) = proxy::parse_reply(rest) {
                assert!(reply.head_len <= rest.len());
                assert!((100..=599).contains(&reply.status));
            }
        }
        1 => {
            if let Ok(request) = serde_json::from_slice::<EnrolRequest>(rest) {
                if let Ok((payload, key)) = request.open() {
                    assert_eq!(payload.public_key.as_bytes(), key.spki_der());
                }
            }
        }
        2 => {
            let _ = serde_json::from_slice::<CheckIn>(rest);
        }
        3 => {
            if let Ok(reply) = serde_json::from_slice::<CheckInResponse>(rest) {
                let interval = reply.interval_s();
                assert!((comms::MIN_CHECKIN_INTERVAL_S..=comms::MAX_CHECKIN_INTERVAL_S).contains(&interval));
            }
        }
        4 => {
            if let Ok(head) = comms::http::parse_head(rest) {
                assert!(head.head_len <= rest.len());
                assert!((100..=599).contains(&head.status));
            }
        }
        5 => {
            if let Ok(items) = ingest::read_batch(rest) {
                assert!(items.len() <= ingest::MAX_BATCH_EVENTS);
                for item in items {
                    if let ingest::Item::Event(event) = item {
                        assert!(event.validate().is_ok());
                    }
                }
            }
        }
        6 => {
            if let Ok(ack) = serde_json::from_slice::<ingest::EventAck>(rest) {
                assert!(ack.rejected.len() <= ingest::MAX_BATCH_EVENTS);
            }
        }
        8 => {
            let _ = serde_json::from_slice::<HaveIdentities>(rest);
            let _ = serde_json::from_slice::<HaveReply>(rest);
            let _ = serde_json::from_slice::<UploadReply>(rest);
            let _ = serde_json::from_slice::<ChunkReply>(rest);
            let _ = serde_json::from_slice::<FileRefused>(rest);
            let _ = serde_json::from_slice::<IdentityUnavailable>(rest);
            if let Ok(batch) = serde_json::from_slice::<InventoryBatch>(rest) {
                let _ = batch.validate();
            }
            let _ = serde_json::from_slice::<InventoryReply>(rest);
            if let Ok(chunk) = serde_json::from_slice::<FileChunk>(rest) {
                assert!(chunk.data.as_bytes().len() <= palisade_proto::comms::repo::CHUNK_LEN);
            }
        }
        9 => {
            if let Ok(upload) = serde_json::from_slice::<UploadIdentities>(rest) {
                for i in upload.identities.iter() {
                    for k in PER_DEVICE_KEYS {
                        assert!(!i.content.as_map().contains_key(*k));
                    }
                }
            }
        }
        _ => {
            if let Ok(reply) = serde_json::from_slice::<EnrolResponse>(rest) {
                assert!(reply.chain.len() <= comms::MAX_CHAIN);
            }
            if let Ok(request) = serde_json::from_slice::<RenewRequest>(rest) {
                if let Ok((payload, key)) = request.open() {
                    assert_eq!(payload.public_key.as_bytes(), key.spki_der());
                }
            }
            if let Ok(reply) = serde_json::from_slice::<RenewResponse>(rest) {
                assert!(reply.chain.len() <= comms::MAX_CHAIN);
            }
        }
    }
});
