//! Integration tests and fuzz corpus seeds for `palisade_proto::local` (#56, #220).

use std::path::Path;

/// Writes seed inputs for `local_ipc_decode`.
///
/// ```text
/// PALISADE_FUZZ_SEED_DIR="$PWD/crates/palisade-proto/fuzz/corpus/local_ipc_decode" \
///     cargo test -p palisade-proto --test local_ipc -- --ignored write_local_ipc_fuzz_seeds
/// ```
#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_local_ipc_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    let write = |name: &str, bytes: &[u8]| {
        std::fs::write(dir.join(format!("seed-{name}")), bytes).unwrap();
    };

    // Canonical v1 protobuf payloads (tag 1 = version 1, tag 2 = verb 1..6).
    let status = &[0x08, 0x01, 0x10, 0x01];
    let subsystems = &[0x08, 0x01, 0x10, 0x02];
    let config_show = &[0x08, 0x01, 0x10, 0x03];
    let collect = &[0x08, 0x01, 0x10, 0x06];
    let unlock = &[
        0x08, 0x01, 0x10, 0x04, 0x18, 0x01, 0x22, 0x04, b'T', b'O', b'K', b'1',
    ];
    let set_level = &[
        0x08, 0x01, 0x10, 0x05, 0x28, 0x03, 0x32, 0x03, b'c', b'h', b'g',
    ];
    // Canonical v1 Ok status reply: outcome=1, state="running", version=1.
    let status_reply = &[
        0x08, 0x01, 0x12, 0x07, b'r', b'u', b'n', b'n', b'i', b'n', b'g', 0x20, 0x01,
    ];

    write("req-status", status);
    write("req-subsystems", subsystems);
    write("req-config-show", config_show);
    write("req-collect", collect);
    write("req-unlock", unlock);
    write("req-set-level", set_level);
    write("reply-status", status_reply);

    // Length-prefixed frames for frame-level decoding.
    let framed = |payload: &[u8]| {
        let mut out = Vec::with_capacity(4 + payload.len());
        out.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
        out.extend_from_slice(payload);
        out
    };
    write("frame-status", &framed(status));
    write("frame-unlock", &framed(unlock));
    write("frame-reply-status", &framed(status_reply));
}

#[cfg(feature = "local-ipc")]
#[test]
fn seed_vectors_match_canonical_encoders() {
    use palisade_proto::local::{
        IpcTamperLevel, Outcome, PROTOCOL_VERSION, Reply, Request, UnlockOperation,
    };

    assert_eq!(Request::Status.encode().unwrap(), &[0x08, 0x01, 0x10, 0x01]);
    assert_eq!(
        Request::Subsystems.encode().unwrap(),
        &[0x08, 0x01, 0x10, 0x02]
    );
    assert_eq!(
        Request::ConfigShow.encode().unwrap(),
        &[0x08, 0x01, 0x10, 0x03]
    );
    assert_eq!(
        Request::CollectDiagnostics.encode().unwrap(),
        &[0x08, 0x01, 0x10, 0x06]
    );
    assert_eq!(
        Request::Unlock {
            operation: UnlockOperation::Stop,
            token: "TOK1".into(),
        }
        .encode()
        .unwrap(),
        &[
            0x08, 0x01, 0x10, 0x04, 0x18, 0x01, 0x22, 0x04, b'T', b'O', b'K', b'1'
        ]
    );
    assert_eq!(
        Request::SetTamperLevel {
            level: IpcTamperLevel::Moderate,
            reason: "chg".into(),
        }
        .encode()
        .unwrap(),
        &[
            0x08, 0x01, 0x10, 0x05, 0x28, 0x03, 0x32, 0x03, b'c', b'h', b'g'
        ]
    );

    let reply = Reply {
        outcome: Outcome::Ok as i32,
        state: "running".into(),
        version: PROTOCOL_VERSION,
        ..Reply::default()
    };
    assert_eq!(
        reply.payload().unwrap(),
        &[
            0x08, 0x01, 0x12, 0x07, b'r', b'u', b'n', b'n', b'i', b'n', b'g', 0x20, 0x01
        ]
    );
}
