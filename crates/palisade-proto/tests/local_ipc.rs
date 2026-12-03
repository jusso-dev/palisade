//! Integration tests and fuzz corpus seeds for `palisade_proto::local` (#56, #220).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_local_ipc_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    let write =
        |name: &str, bytes: &[u8]| std::fs::write(dir.join(format!("seed-{name}")), bytes).unwrap();
    let status: &[u8] = &[0x08, 0x01, 0x10, 0x01];
    let unlock: &[u8] = &[
        0x08, 0x01, 0x10, 0x04, 0x18, 0x01, 0x22, 0x04, b'T', b'O', b'K', b'1',
    ];
    let reply: &[u8] = &[
        0x08, 0x01, 0x12, 0x07, b'r', b'u', b'n', b'n', b'i', b'n', b'g', 0x20, 0x01,
    ];
    for (name, bytes) in [
        ("req-status", status),
        ("req-subsystems", &[0x08, 0x01, 0x10, 0x02]),
        ("req-config-show", &[0x08, 0x01, 0x10, 0x03]),
        ("req-collect", &[0x08, 0x01, 0x10, 0x06]),
        ("req-unlock", unlock),
        (
            "req-set-level",
            &[
                0x08, 0x01, 0x10, 0x05, 0x28, 0x03, 0x32, 0x03, b'c', b'h', b'g',
            ],
        ),
        ("reply-status", reply),
    ] {
        write(name, bytes);
    }
    for (name, payload) in [
        ("frame-status", status),
        ("frame-unlock", unlock),
        ("frame-reply-status", reply),
    ] {
        let len = u32::try_from(payload.len()).unwrap().to_le_bytes();
        write(name, &[&len[..], payload].concat());
    }
}

#[cfg(feature = "local-ipc")]
#[test]
fn seed_vectors_match_canonical_encoders() {
    use palisade_proto::local::{
        IpcTamperLevel, Outcome, PROTOCOL_VERSION, Reply, Request, UnlockOperation,
    };
    let cases: [(Request, &[u8]); 6] = [
        (Request::Status, &[0x08, 0x01, 0x10, 0x01]),
        (Request::Subsystems, &[0x08, 0x01, 0x10, 0x02]),
        (Request::ConfigShow, &[0x08, 0x01, 0x10, 0x03]),
        (Request::CollectDiagnostics, &[0x08, 0x01, 0x10, 0x06]),
        (
            Request::Unlock {
                operation: UnlockOperation::Stop,
                token: "TOK1".into(),
            },
            &[
                0x08, 0x01, 0x10, 0x04, 0x18, 0x01, 0x22, 0x04, b'T', b'O', b'K', b'1',
            ],
        ),
        (
            Request::SetTamperLevel {
                level: IpcTamperLevel::Moderate,
                reason: "chg".into(),
            },
            &[
                0x08, 0x01, 0x10, 0x05, 0x28, 0x03, 0x32, 0x03, b'c', b'h', b'g',
            ],
        ),
    ];
    for (req, expected) in cases {
        assert_eq!(req.encode().unwrap(), expected);
    }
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
