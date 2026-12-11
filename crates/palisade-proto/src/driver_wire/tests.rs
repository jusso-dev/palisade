#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;

fn sample_request() -> VerdictRequest {
    VerdictRequest {
        request_id: 0x0123_4567_89ab_cdef,
        pid: 4120,
        tid: 4124,
        parent_pid: 1024,
        process_image_file_id: [0x11; 16],
        target_file_id: [0x22; 16],
        volume_guid: [0x33; 16],
        path: r"\Device\HarddiskVolume3\Users\alice\Downloads\tool.exe".to_owned(),
        stream_name: None,
        is_ads: false,
        access_kind: AccessKind::ProcessImage,
        user_sid: "S-1-5-21-3623811015-3361044348-30300820-1013".to_owned(),
        session_id: 1,
        integrity_level: 0x2000,
        token_elevation: TokenElevation::Limited,
        creation_time: 133_800_000_000_000_000,
        cached_sha256: Some([0xab; 32]),
    }
}

fn sample_reply() -> VerdictReply {
    VerdictReply {
        request_id: 0x0123_4567_89ab_cdef,
        verdict: Verdict::Deny,
        cache_ttl_secs: 300,
        reason_code: 42,
        rule_id: [0x7e; 16],
    }
}

#[test]
fn repr_c_layout_sizes_and_alignment() {
    assert_eq!(core::mem::size_of::<WireVersion>(), 4);
    assert_eq!(core::mem::size_of::<WireHeader>(), WIRE_HEADER_LEN);
    assert_eq!(
        core::mem::size_of::<VerdictRequestFixed>(),
        VERDICT_REQUEST_FIXED_LEN
    );
    assert_eq!(
        core::mem::size_of::<VerdictReplyFixed>(),
        40 // 36 bytes of fields + 4 bytes tail padding for 8-byte alignment
    );
    assert_eq!(core::mem::align_of::<WireHeader>(), 4);
    assert_eq!(core::mem::align_of::<VerdictRequestFixed>(), 8);
    assert_eq!(core::mem::align_of::<VerdictReplyFixed>(), 8);
}

#[test]
fn version_negotiation_n_minus_one_rules() {
    let v1_1 = WireVersion::new(1, 1);
    let v1_0 = WireVersion::new(1, 0);
    let v1_2 = WireVersion::new(1, 2);
    let v2_1 = WireVersion::new(2, 1);
    let v2_0 = WireVersion::new(2, 0);

    assert_eq!(
        negotiate_version(v1_1, v1_1),
        VersionNegotiation::Compatible { negotiated: v1_1 }
    );
    assert_eq!(
        negotiate_version(v1_1, v1_0),
        VersionNegotiation::Compatible { negotiated: v1_0 }
    );
    assert_eq!(
        negotiate_version(v1_1, v1_2),
        VersionNegotiation::MinorIncompatible {
            driver: v1_1,
            agent: v1_2
        }
    );
    assert_eq!(
        negotiate_version(WireVersion::new(1, 3), v1_1),
        VersionNegotiation::MinorIncompatible {
            driver: WireVersion::new(1, 3),
            agent: v1_1
        }
    );
    assert_eq!(
        negotiate_version(v1_0, v1_0),
        VersionNegotiation::Compatible { negotiated: v1_0 }
    );
    assert_eq!(
        negotiate_version(v1_1, v2_1),
        VersionNegotiation::MajorMismatch {
            driver: v1_1,
            agent: v2_1
        }
    );
    assert_eq!(
        negotiate_version(v2_0, v1_1),
        VersionNegotiation::MajorMismatch {
            driver: v2_0,
            agent: v1_1
        }
    );
    assert_eq!(WireVersion::unpack(v1_1.pack()), v1_1);
    assert_eq!(v1_1.to_string(), "1.1");
}

#[test]
fn verdict_request_round_trip_and_determinism() {
    let req = sample_request();
    let frame1 = encode_message(&WireMessage::VerdictRequest(req.clone())).unwrap();
    let frame2 = req.encode_frame().unwrap();
    assert_eq!(frame1, frame2);

    let (header, decoded) = decode_message(&frame1).unwrap();
    assert_eq!(header.major, DRIVER_WIRE_MAJOR);
    assert_eq!(header.minor, DRIVER_WIRE_MINOR);
    assert_eq!(header.kind, WireMessageKind::VerdictRequest as u32);
    assert_eq!(decoded, WireMessage::VerdictRequest(req));

    // Re-encoding decoded message produces identical canonical bytes.
    let reencoded = encode_message(&decoded).unwrap();
    assert_eq!(reencoded, frame1);
}

#[test]
fn verdict_request_variants_ads_and_no_sha256() {
    for access_kind in [
        AccessKind::ProcessImage,
        AccessKind::Library,
        AccessKind::Driver,
        AccessKind::DataExec,
    ] {
        assert_eq!(AccessKind::from_core(access_kind.to_core()), access_kind);
        for elevation in [
            TokenElevation::Default,
            TokenElevation::Full,
            TokenElevation::Limited,
        ] {
            let mut req = sample_request();
            req.access_kind = access_kind;
            req.token_elevation = elevation;
            req.is_ads = true;
            req.stream_name = Some("hidden.exe".to_owned());
            req.cached_sha256 = None;

            let bytes = req.encode_frame().unwrap();
            let (_, msg) = decode_message(&bytes).unwrap();
            assert_eq!(msg, WireMessage::VerdictRequest(req));
        }
    }
}

#[test]
fn verdict_reply_round_trip_all_verdicts() {
    for verdict in [Verdict::Allow, Verdict::Deny, Verdict::AuditAllow] {
        assert_eq!(Verdict::from_core(verdict.to_core()), verdict);
        let mut reply = sample_reply();
        reply.verdict = verdict;
        let bytes = reply.encode_frame();
        assert_eq!(bytes.len(), WIRE_HEADER_LEN + VERDICT_REPLY_PAYLOAD_LEN);
        let (header, msg) = decode_message(&bytes).unwrap();
        assert_eq!(header.kind, WireMessageKind::VerdictReply as u32);
        assert_eq!(msg, WireMessage::VerdictReply(reply));
    }
}

#[test]
fn decode_accepts_n_minus_one_and_rejects_incompatible_versions() {
    let reply = sample_reply();
    let v1_0_frame = reply.encode_frame_with_version(WireVersion::new(1, 0));
    let (hdr, msg) = decode_message_for_version(&v1_0_frame, WireVersion::new(1, 1)).unwrap();
    assert_eq!(hdr.version(), WireVersion::new(1, 0));
    assert_eq!(msg, WireMessage::VerdictReply(reply));

    let v1_2_frame = reply.encode_frame_with_version(WireVersion::new(1, 2));
    assert!(matches!(
        decode_message_for_version(&v1_2_frame, WireVersion::new(1, 1)),
        Err(WireError::IncompatibleVersion { .. })
    ));

    let v2_0_frame = reply.encode_frame_with_version(WireVersion::new(2, 0));
    assert!(matches!(
        decode_message_for_version(&v2_0_frame, WireVersion::new(1, 1)),
        Err(WireError::IncompatibleVersion { .. })
    ));
}

#[test]
fn malformed_inputs_never_panic_and_reject_truncation_every_offset() {
    let req_bytes = sample_request().encode_frame().unwrap();
    for cut in 0..req_bytes.len() {
        let err = decode_message(&req_bytes[..cut]).unwrap_err();
        assert_eq!(
            err,
            WireError::Truncated,
            "cut at {cut} must fail truncated"
        );
    }

    let reply_bytes = sample_reply().encode_frame();
    for cut in 0..reply_bytes.len() {
        let err = decode_message(&reply_bytes[..cut]).unwrap_err();
        assert_eq!(
            err,
            WireError::Truncated,
            "cut at {cut} must fail truncated"
        );
    }
}

#[test]
fn rejects_trailing_bytes_magic_kind_discriminants_and_invariants() {
    // Trailing byte
    let mut with_extra = sample_reply().encode_frame().to_vec();
    with_extra.push(0x99);
    assert_eq!(
        decode_message(&with_extra).unwrap_err(),
        WireError::TrailingBytes { extra: 1 }
    );

    // Invalid magic
    let mut bad_magic = sample_reply().encode_frame();
    bad_magic[0] = b'X';
    assert_eq!(
        decode_message(&bad_magic).unwrap_err(),
        WireError::InvalidMagic(*b"XLSD")
    );

    // Unknown message kind
    let mut bad_kind = sample_reply().encode_frame();
    bad_kind[8..12].copy_from_slice(&99u32.to_le_bytes());
    assert_eq!(
        decode_message(&bad_kind).unwrap_err(),
        WireError::UnknownMessageKind(99)
    );

    // Invalid verdict discriminant
    let mut bad_verdict = sample_reply().encode_frame();
    bad_verdict[24..28].copy_from_slice(&7u32.to_le_bytes());
    assert_eq!(
        decode_message(&bad_verdict).unwrap_err(),
        WireError::InvalidVerdict(7)
    );

    // Unknown flags in VerdictRequest
    let mut bad_flags = sample_request().encode_frame().unwrap();
    // Header is 16 bytes; flags is at offset 16 + 36 = 52..56
    bad_flags[52..56].copy_from_slice(&0x8000_0000u32.to_le_bytes());
    assert_eq!(
        decode_message(&bad_flags).unwrap_err(),
        WireError::UnknownFlags(0x8000_0000)
    );

    // Non-zero reserved field in VerdictRequest (offset 16 + 140 = 156..160)
    let mut bad_reserved = sample_request().encode_frame().unwrap();
    bad_reserved[156..160].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(
        decode_message(&bad_reserved).unwrap_err(),
        WireError::NonZeroReserved(1)
    );

    // Non-zero SHA-256 bytes without HAS_SHA256 flag
    let mut bad_sha = sample_request().encode_frame().unwrap();
    bad_sha[52..56].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        decode_message(&bad_sha).unwrap_err(),
        WireError::UnexpectedSha256Bytes
    );

    // Invalid AccessKind (offset 16 + 24 = 40..44)
    let mut bad_access = sample_request().encode_frame().unwrap();
    bad_access[40..44].copy_from_slice(&9u32.to_le_bytes());
    assert_eq!(
        decode_message(&bad_access).unwrap_err(),
        WireError::InvalidAccessKind(9)
    );

    // Invalid TokenElevation (offset 16 + 32 = 48..52)
    let mut bad_elev = sample_request().encode_frame().unwrap();
    bad_elev[48..52].copy_from_slice(&9u32.to_le_bytes());
    assert_eq!(
        decode_message(&bad_elev).unwrap_err(),
        WireError::InvalidTokenElevation(9)
    );

    // Invalid UTF-8 in path
    let mut bad_utf8 = sample_request().encode_frame().unwrap();
    bad_utf8[WIRE_HEADER_LEN + VERDICT_REQUEST_FIXED_LEN] = 0xff;
    assert_eq!(
        decode_message(&bad_utf8).unwrap_err(),
        WireError::InvalidUtf8("path")
    );

    // Embedded NUL in path
    let mut nul_path = sample_request();
    nul_path.path.push('\0');
    assert_eq!(
        nul_path.encode_frame().unwrap_err(),
        WireError::EmbeddedNul("path")
    );

    // Empty path rejected
    let mut empty_path = sample_request();
    empty_path.path.clear();
    assert_eq!(
        empty_path.encode_frame().unwrap_err(),
        WireError::EmptyField("path")
    );

    // Inconsistent ADS flag
    let mut bad_ads = sample_request();
    bad_ads.is_ads = true;
    bad_ads.stream_name = None;
    assert_eq!(
        bad_ads.encode_frame().unwrap_err(),
        WireError::InconsistentAdsFlag
    );

    let mut bad_ads2 = sample_request();
    bad_ads2.is_ads = false;
    bad_ads2.stream_name = Some("stream".to_owned());
    assert_eq!(
        bad_ads2.encode_frame().unwrap_err(),
        WireError::InconsistentAdsFlag
    );

    // Oversized frame rejected
    let oversized = vec![0u8; MAX_FRAME_BYTES + 1];
    assert_eq!(
        decode_message(&oversized).unwrap_err(),
        WireError::InvalidPayloadLength {
            declared: MAX_FRAME_BYTES + 1
        }
    );

    // Length overflow / field too long (path_len is at offset 16 + 128 = 144..148)
    let mut huge_len = sample_request().encode_frame().unwrap();
    huge_len[144..148].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        decode_message(&huge_len),
        Err(WireError::FieldTooLong { field: "path", .. })
    ));
}

#[test]
fn fuzz_corpus_mutations_never_panic() {
    // Deterministic PRNG (xorshift64) mutating valid request/reply frames across 512 cases
    // to ensure the decoder is fuzz-ready and strictly total.
    let seeds = [
        sample_request().encode_frame().unwrap(),
        sample_reply().encode_frame().to_vec(),
    ];
    let mut state: u64 = 0x517c_c1b7_2722_0a95;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    for seed in &seeds {
        for _ in 0..256 {
            let mut mutated = seed.clone();
            let mutations = usize::try_from((next_u64() % 4) + 1).unwrap();
            for _ in 0..mutations {
                let idx =
                    usize::try_from(next_u64() % u64::try_from(mutated.len()).unwrap()).unwrap();
                mutated[idx] ^= u8::try_from(next_u64() & 0xff).unwrap();
            }
            if let Ok((_, msg)) = decode_message(&mutated) {
                // Any accepted frame must re-encode cleanly without error.
                let reencoded = encode_message(&msg).unwrap();
                let (_, roundtrip) = decode_message(&reencoded).unwrap();
                assert_eq!(roundtrip, msg);
            }
        }
    }
}
