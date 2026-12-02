//! Tests for the agent-server messages.

#![allow(clippy::indexing_slicing)]

use std::str::FromStr;

use proptest::prelude::*;

use super::code::{self, CodeError, Pepper};
use super::proxy::{self, ProxyError};
use super::*;
use crate::pki::leaf_key::LeafKey;

fn facts() -> DeviceFacts {
    DeviceFacts {
        hostname: Text::new("ws-01").unwrap(),
        fqdn: Some(DnsName::from_str("ws-01.corp.example").unwrap()),
        os: Name::new("Windows 11 Pro").unwrap(),
        os_build: Some(Text::new("26100").unwrap()),
        arch: Some(Text::new("x86_64").unwrap()),
        smbios_uuid: None,
        serial: None,
        macs: BoundedVec::new(vec![Text::new("aa:bb:cc:dd:ee:ff").unwrap()]).unwrap(),
        domain: None,
        agent_version: Text::new("0.1.0").unwrap(),
        server_roles: BoundedVec::default(),
    }
}

fn payload(key: &LeafKey) -> EnrolPayload {
    EnrolPayload {
        code: Text::new("ABCDEFGHJKMN").unwrap(),
        public_key: Base64::new(key.public_key().spki_der().to_vec()).unwrap(),
        key_protection: KeyProtection::Software,
        nonce: Base64::new(vec![7; 32]).unwrap(),
        created_at: Timestamp::from_unix_micros(1_795_478_400_000_000).unwrap(),
        facts: facts(),
        escrowed_secret: None,
    }
}

#[test]
fn an_enrolment_request_opens_with_its_own_key() {
    let (key, _) = LeafKey::generate().unwrap();
    let request = EnrolRequest::sign(&payload(&key), &key).unwrap();
    let json = serde_json::to_string(&request).unwrap();
    let back: EnrolRequest = serde_json::from_str(&json).unwrap();
    let (opened, public) = back.open().unwrap();
    assert_eq!(opened, payload(&key));
    assert_eq!(&public, key.public_key());
}

#[test]
fn an_enrolment_request_with_a_changed_payload_or_key_is_refused() {
    let (key, _) = LeafKey::generate().unwrap();
    let (other, _) = LeafKey::generate().unwrap();
    let request = EnrolRequest::sign(&payload(&key), &key).unwrap();

    // Signed by another key than the one it names.
    let forged = EnrolRequest::sign(&payload(&key), &other).unwrap();
    assert_eq!(forged.open().unwrap_err(), WireError::BadProof);

    // The payload changed after signing.
    let mut changed = payload(&key);
    changed.code = Text::new("ZZZZZZZZZZZZ").unwrap();
    let tampered = EnrolRequest {
        payload: Base64::new(serde_json::to_vec(&changed).unwrap()).unwrap(),
        signature: request.signature.clone(),
    };
    assert_eq!(tampered.open().unwrap_err(), WireError::BadProof);

    // Not a payload at all.
    let junk = EnrolRequest {
        payload: Base64::new(b"{}".to_vec()).unwrap(),
        signature: request.signature.clone(),
    };
    assert_eq!(junk.open().unwrap_err(), WireError::Malformed);

    // An Ed25519 key, validly encoded: malformed, not a bad proof.
    let mut signer = crate::pki::SoftwareSigner::new();
    let kid = signer
        .generate(
            crate::pki::KeyPurpose::PolicySigning,
            crate::pki::SignatureAlgorithm::Ed25519,
        )
        .unwrap();
    let mut ed = payload(&key);
    ed.public_key = Base64::new(
        crate::pki::Signer::public_key(&signer, &kid)
            .unwrap()
            .spki_der()
            .to_vec(),
    )
    .unwrap();
    let ed_request = EnrolRequest {
        payload: Base64::new(serde_json::to_vec(&ed).unwrap()).unwrap(),
        signature: request.signature.clone(),
    };
    assert_eq!(ed_request.open().unwrap_err(), WireError::Malformed);

    // A payload whose key is not P-384.
    let mut bad_key = payload(&key);
    bad_key.public_key = Base64::new(vec![0x30, 0x00]).unwrap();
    let bad = EnrolRequest {
        payload: Base64::new(serde_json::to_vec(&bad_key).unwrap()).unwrap(),
        signature: request.signature,
    };
    assert_eq!(bad.open().unwrap_err(), WireError::Malformed);
}

#[test]
fn messages_refuse_unknown_fields_and_oversized_values() {
    let extra = r#"{"payload":"","signature":"","admin":true}"#;
    assert!(serde_json::from_str::<EnrolRequest>(extra).is_err());
    let long_sig = format!(r#"{{"payload":"","signature":"{}"}}"#, "A".repeat(200));
    assert!(serde_json::from_str::<EnrolRequest>(&long_sig).is_err());
    let not_b64 = r#"{"payload":"!!!!","signature":""}"#;
    assert!(serde_json::from_str::<EnrolRequest>(not_b64).is_err());
    assert!(Base64::<2>::new(vec![1, 2, 3]).is_err());
    assert_eq!(
        format!("{:?}", Base64::<4>::new(vec![1]).unwrap()),
        "Base64(1 bytes)"
    );
}

#[test]
fn check_in_round_trips_and_the_interval_is_clamped() {
    let check_in = CheckIn {
        agent_version: Text::new("0.1.0").unwrap(),
        os_build: None,
        uptime_s: 42,
        policy_version: Some(3),
        bundle_hash: None,
        signature_mode: None,
        policy_status: None,
        trust_version: 1,
        health: HealthSummary::Healthy,
        ips: BoundedVec::new(vec![IpAddress::from_str("192.0.2.1").unwrap()]).unwrap(),
        mode: None,
        identity_room: None,
        detail: None,
        health_version: None,
        health_delta: None,
        confirmed_unlock_revocations: BoundedVec::default(),
        arch: None,
        update_report: None,
        smbios_uuid: None,
        macs: BoundedVec::default(),
        confirmed_cli_lockout_reset: None,
        confirmed_release_nonce: None,
        server_roles: BoundedVec::default(),
    };
    let json = serde_json::to_string(&check_in).unwrap();
    assert!(!json.contains("\"mode\""), "{json}");
    assert_eq!(serde_json::from_str::<CheckIn>(&json).unwrap(), check_in);

    // The mode report (#69): optional, and strict when present.
    assert!(!json.contains("signature_mode"));
    let with_mode = CheckIn {
        signature_mode: Some(crate::policy_bundle::SignatureMode::Enforce),
        mode: Some(ModeReport {
            mode: crate::events::Mode::Learning,
            status: palisade_policy::mode::ProtectionStatus::Learning,
            until: Some(Timestamp::from_unix_micros(7_200_000_000).unwrap()),
            time_box_held: false,
            class_defaults: None,
        }),
        ..check_in.clone()
    };
    let json = serde_json::to_value(&with_mode).unwrap();
    assert_eq!(json["signature_mode"], "enforce");
    assert_eq!(json["mode"]["mode"], "learning");
    assert_eq!(json["mode"]["status"], "learning");
    assert!(json["mode"].get("time_box_held").is_none());
    assert_eq!(
        serde_json::from_value::<CheckIn>(json.clone()).unwrap(),
        with_mode
    );
    let mut bad = json;
    bad["mode"]["extra"] = serde_json::json!(1);
    assert!(serde_json::from_value::<CheckIn>(bad).is_err());

    let mut reply = CheckInResponse {
        server_time: Timestamp::from_unix_micros(0).unwrap(),
        policy_version: None,
        bundle_hash: None,
        trust_version: 1,
        next_checkin_s: 0,
        commands: BoundedVec::default(),
        revoked_unlock_nonces: BoundedVec::default(),
        update_offer: None,
        revocation_version: 0,
        quarantined: false,
        cli_lockout_reset_id: None,
        release_command: None,
        resync_health: false,
    };
    assert_eq!(reply.interval_s(), MIN_CHECKIN_INTERVAL_S);
    reply.next_checkin_s = u32::MAX;
    assert_eq!(reply.interval_s(), MAX_CHECKIN_INTERVAL_S);
    reply.next_checkin_s = 60;
    assert_eq!(reply.interval_s(), 60);
    assert_eq!(
        serde_json::to_string(&ErrorCode::CodeRejected).unwrap(),
        r#""code_rejected""#
    );
}

#[test]
fn wire_errors_have_messages() {
    for e in [
        WireError::TooLarge,
        WireError::Encode,
        WireError::Malformed,
        WireError::BadProof,
        WireError::Sign(crate::pki::SignerError::NotX509),
    ] {
        assert!(!e.to_string().is_empty());
    }
}

// ---------------------------------------------------------------------------
// Registration codes
// ---------------------------------------------------------------------------

#[test]
fn codes_normalise_case_spaces_and_hyphens() {
    let a = code::normalise("abcd-efgh-jkmn").unwrap();
    let b = code::normalise("ABCD EFGH JKMN").unwrap();
    assert_eq!(a, b);
    assert_eq!(a.expose(), "ABCDEFGHJKMN");
    assert_eq!(format!("{a:?}"), "Code([REDACTED])");
    assert_eq!(code::normalise("ABCDEFGHJKM"), Err(CodeError::Length));
    assert_eq!(code::normalise(&"A".repeat(25)), Err(CodeError::Length));
    // Confusable characters are not in the alphabet.
    for bad in [
        "ABCDEFGHJKM0",
        "ABCDEFGHJKMO",
        "ABCDEFGHJKM1",
        "ABCDEFGHJKMI",
        "ABCDEFGHJKMU",
        "ABCDEFGHJKMÄ",
    ] {
        assert_eq!(code::normalise(bad), Err(CodeError::Character), "{bad}");
    }
    for e in [CodeError::Length, CodeError::Character, CodeError::Random] {
        assert!(!e.to_string().is_empty());
    }
}

#[test]
fn generated_codes_have_the_length_asked_for() {
    assert_eq!(code::generate(11), Err(CodeError::Length));
    assert_eq!(code::generate(25), Err(CodeError::Length));
    for len in [code::MIN_LEN, code::DEFAULT_LEN, code::MAX_LEN] {
        let c = code::generate(len).unwrap();
        assert_eq!(c.expose().len(), len);
        assert_eq!(code::normalise(c.expose()).unwrap(), c);
    }
    // Two draws differ (a collision has odds of about 2^-98).
    assert_ne!(code::generate(20).unwrap(), code::generate(20).unwrap());
}

#[test]
fn the_stored_hash_depends_on_the_pepper() {
    let c = code::normalise("ABCDEFGHJKMN").unwrap();
    let p1 = Pepper::new(&[1; 32]);
    let p2 = Pepper::new(&[2; 32]);
    assert_eq!(
        p1.hash(&c),
        p1.hash(&code::normalise("abcd-efgh-jkmn").unwrap())
    );
    assert_ne!(p1.hash(&c), p2.hash(&c));
    assert_eq!(format!("{p1:?}"), "Pepper([REDACTED])");
}

proptest! {
    #[test]
    fn every_generated_code_uses_only_the_alphabet(len in code::MIN_LEN..=code::MAX_LEN) {
        let c = code::generate(len).unwrap();
        prop_assert_eq!(c.expose().len(), len);
        prop_assert!(c.expose().bytes().all(|b| code::ALPHABET.contains(&b)));
    }

    #[test]
    fn normalise_never_panics_and_accepts_only_the_alphabet(text in "\\PC{0,40}") {
        if let Ok(c) = code::normalise(&text) {
            prop_assert!((code::MIN_LEN..=code::MAX_LEN).contains(&c.expose().len()));
            prop_assert!(c.expose().bytes().all(|b| code::ALPHABET.contains(&b)));
        }
    }
}

// ---------------------------------------------------------------------------
// Proxy CONNECT
// ---------------------------------------------------------------------------

#[test]
fn connect_requests_name_the_target_and_optional_credentials() {
    let r = proxy::connect_request("palisade.example", 443, None).unwrap();
    assert_eq!(
        r,
        b"CONNECT palisade.example:443 HTTP/1.1\r\nHost: palisade.example:443\r\n\r\n"
    );
    let r = proxy::connect_request("2001:db8::1", 8444, Some("Basic dXNlcjpwdw==")).unwrap();
    assert_eq!(
        String::from_utf8(r).unwrap(),
        "CONNECT [2001:db8::1]:8444 HTTP/1.1\r\nHost: [2001:db8::1]:8444\r\nProxy-Authorization: Basic dXNlcjpwdw==\r\n\r\n"
    );
    for bad in ["", "a b", "a\r\nX: y", "user@host", "host/path"] {
        assert_eq!(
            proxy::connect_request(bad, 443, None),
            Err(ProxyError::BadTarget),
            "{bad:?}"
        );
    }
    assert_eq!(
        proxy::connect_request("h", 1, Some("Basic x\r\nInjected: 1")),
        Err(ProxyError::BadTarget)
    );
    assert_eq!(
        proxy::connect_request("h", 1, Some("")),
        Err(ProxyError::BadTarget)
    );
}

#[test]
fn proxy_replies_parse_strictly() {
    let ok = b"HTTP/1.1 200 Connection established\r\nVia: proxy\r\n\r\n\x16\x03";
    let reply = proxy::parse_reply(ok).unwrap();
    assert!(reply.is_open());
    assert_eq!(reply.status, 200);
    assert_eq!(&ok[reply.head_len..], b"\x16\x03");

    let bare = proxy::parse_reply(b"HTTP/1.0 200\r\n\r\n").unwrap();
    assert!(bare.is_open());

    let denied = proxy::parse_reply(
        b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n",
    )
    .unwrap();
    assert!(!denied.is_open());
    assert_eq!(denied.status, 407);

    assert_eq!(
        proxy::parse_reply(b"HTTP/1.1 200 OK\r\n"),
        Err(ProxyError::Incomplete)
    );
    assert_eq!(proxy::parse_reply(b""), Err(ProxyError::Incomplete));
    for bad in [
        &b"HTTP/2 200\r\n\r\n"[..],
        b"HTTP/1.1 20x OK\r\n\r\n",
        b"HTTP/1.1 099 Low\r\n\r\n",
        b"HTTP/1.1 600 High\r\n\r\n",
        b"HTTP/1.1 200OK\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nNo colon\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nBad name: x\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n: empty\r\n\r\n",
        b"HTTP/1.1 200 OK\nX: y\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nX: a\rb\r\n\r\n",
        b"HTTP/1.1 200 O\x00K\r\n\r\n",
    ] {
        assert_eq!(
            proxy::parse_reply(bad),
            Err(ProxyError::Malformed),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
    let mut big = b"HTTP/1.1 200 OK\r\n".to_vec();
    big.resize(proxy::MAX_HEAD + 1, b'a');
    assert_eq!(proxy::parse_reply(&big), Err(ProxyError::TooLarge));
    let mut many = b"HTTP/1.1 200 OK\r\n".to_vec();
    for _ in 0..=proxy::MAX_HEADERS {
        many.extend_from_slice(b"X: y\r\n");
    }
    many.extend_from_slice(b"\r\n");
    assert_eq!(proxy::parse_reply(&many), Err(ProxyError::TooLarge));
    for e in [
        ProxyError::Incomplete,
        ProxyError::TooLarge,
        ProxyError::Malformed,
        ProxyError::BadTarget,
    ] {
        assert!(!e.to_string().is_empty());
    }
}

#[test]
fn response_heads_report_framing_and_retry_after() {
    use super::http::{HeadError, parse_head};
    let h =
        parse_head(b"HTTP/1.1 429 Too Many\r\nRetry-After: 30\r\nContent-Length:  12 \r\n\r\nbody")
            .unwrap();
    assert_eq!(h.status, 429);
    assert_eq!(h.retry_after, Some(30));
    assert_eq!(h.content_length, Some(12));
    assert!(!h.transfer_encoding);
    let h = parse_head(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nRetry-After: Wed, 21 Oct 2026 07:28:00 GMT\r\n\r\n").unwrap();
    assert!(h.transfer_encoding);
    assert_eq!(h.retry_after, None);
    assert_eq!(h.content_length, None);
    for bad in [
        &b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n"[..],
        b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1 2\r\n\r\n",
    ] {
        assert_eq!(
            parse_head(bad),
            Err(HeadError::Malformed),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
    for e in [
        HeadError::Incomplete,
        HeadError::TooLarge,
        HeadError::Malformed,
    ] {
        assert!(!e.to_string().is_empty());
    }
}

proptest! {
    #[test]
    fn proxy_parsing_never_panics_and_heads_fit(input in proptest::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(reply) = proxy::parse_reply(&input) {
            prop_assert!(reply.head_len <= input.len());
            prop_assert!((100..=599).contains(&reply.status));
            prop_assert_eq!(&input[reply.head_len - 4..reply.head_len], b"\r\n\r\n");
        }
    }
}

fn event_json(seq: u64) -> String {
    let prev = if seq == 0 {
        String::new()
    } else {
        format!(",\"prev_hash\":\"{}\"", "ab".repeat(32))
    };
    format!(
        "{{\"schema_version\":\"1.0.0\",\"event_id\":\"01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f\",\
         \"event_type\":\"agent.started\",\"category\":\"agent\",\"action\":\"start\",\
         \"outcome\":\"info\",\"severity\":2,\"description\":\"Started.\",\
         \"ts\":\"2026-11-24T03:15:22.123456Z\",\"clock_synced\":true,\
         \"tenant_id\":\"01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f\",\
         \"host\":{{\"id\":\"01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f\"}},\"seq\":{seq}{prev}}}"
    )
}

#[test]
fn an_event_batch_is_written_from_canonical_json_and_read_item_by_item() {
    let a = event_json(0);
    let b = event_json(1);
    // A valid shape with a broken chain rule: seq 2 without `prev_hash`.
    let c = event_json(2).replace(&format!(",\"prev_hash\":\"{}\"", "ab".repeat(32)), "");
    let body = ingest::write_batch([a.as_bytes(), b.as_bytes(), c.as_bytes(), b"{\"x\":1}"]);
    let items = ingest::read_batch(&body).unwrap();
    assert_eq!(items.len(), 4);
    assert!(matches!(&items[0], ingest::Item::Event(e) if e.seq == 0));
    assert_eq!(items[1].seq(), Some(1));
    assert!(matches!(items[2], ingest::Item::Invalid { seq: 2 }));
    assert!(matches!(items[3], ingest::Item::Unreadable));
    assert_eq!(items[3].seq(), None);
    assert_eq!(ingest::write_batch(std::iter::empty()), b"{\"events\":[]}");

    // A future schema version is invalid, not unreadable.
    let future = event_json(3).replace("\"1.0.0\"", "\"2.0.0\"");
    let items = ingest::read_batch(&ingest::write_batch([future.as_bytes()])).unwrap();
    assert!(matches!(items[0], ingest::Item::Invalid { seq: 3 }));
}

#[test]
fn an_event_batch_envelope_is_strict_and_bounded() {
    assert_eq!(
        ingest::read_batch(b"{\"events\":[],\"more\":1}").unwrap_err(),
        WireError::Malformed
    );
    assert_eq!(ingest::read_batch(b"[]").unwrap_err(), WireError::Malformed);
    let big = vec![b' '; ingest::MAX_EVENTS_BODY + 1];
    assert_eq!(ingest::read_batch(&big).unwrap_err(), WireError::TooLarge);
    let many = ingest::write_batch(std::iter::repeat_n(
        &b"{}"[..],
        ingest::MAX_BATCH_EVENTS + 1,
    ));
    assert_eq!(ingest::read_batch(&many).unwrap_err(), WireError::Malformed);
}

#[test]
fn compact_batches_preserve_literal_gaps_and_refuse_damaged_or_oversized_expansions() {
    use super::ingest::summary_chain::{encode, expand};
    use crate::secrets::sha256_hex;
    let first = event_json(0);
    let literal_gap = event_json(11);
    let linked = event_json(12).replace(
        &"ab".repeat(32),
        &sha256_hex(literal_gap.as_bytes()).to_string(),
    );
    let rows = [first.as_bytes(), literal_gap.as_bytes(), linked.as_bytes()];
    let encoded = encode(&rows).unwrap();
    let restored = expand(&encoded).unwrap();
    assert_eq!(restored, ingest::write_batch(rows));
    assert_eq!(
        ingest::read_batch(&encoded)
            .unwrap()
            .iter()
            .map(ingest::Item::seq)
            .collect::<Vec<_>>(),
        [Some(0), Some(11), Some(12)]
    );
    let encoded = String::from_utf8(encoded).unwrap();
    assert_eq!(encoded.matches(&"ab".repeat(32)).count(), 1);
    assert!(expand(encoded.replace("Started.", "Altered.").as_bytes()).is_err());
    assert!(encode(&[first.as_bytes(), br#"{"future":{}}"#]).is_none());
    assert!(encode(&[first.as_bytes(), br#"{"seq":2, "prev_hash":null}"#]).is_none());
    for mask_values in [
        "[262144,[null]]",
        "[3,[0]]",
        "[1,[0,1]]",
        "[18446744073709551615,[]]",
    ] {
        let malformed = format!(r#"{{"chain_v1":[{mask_values}],"sha256":""}}"#);
        assert_eq!(expand(malformed.as_bytes()), Err(WireError::Malformed));
    }
    // The shorter field-name-free batch fits on the wire. Expanding its
    // repeated ts_agent_monotonic field names takes the ordinary batch over the route cap.
    let width = ingest::MAX_EVENTS_BODY / 1000 - 14;
    let item = format!(r#"[1024,["{}"]]"#, "x".repeat(width));
    let body = format!(
        r#"{{"chain_v1":[{}],"sha256":""}}"#,
        vec![item; 1000].join(",")
    );
    assert!(body.len() <= ingest::MAX_EVENTS_BODY);
    assert_eq!(expand(body.as_bytes()), Err(WireError::TooLarge));
}

#[test]
fn an_event_ack_round_trips_and_refuses_unknown_fields() {
    let ack = ingest::EventAck {
        acked_seq: Some(9),
        stored: 8,
        duplicates: 1,
        rejected: BoundedVec::new(vec![ingest::Rejected {
            seq: 4,
            reason: ingest::RejectReason::WrongDevice,
        }])
        .unwrap(),
    };
    let json = serde_json::to_string(&ack).unwrap();
    assert!(json.contains("\"wrong_device\""));
    assert_eq!(
        serde_json::from_str::<ingest::EventAck>(&json).unwrap(),
        ack
    );
    let empty = ingest::EventAck {
        acked_seq: None,
        stored: 0,
        duplicates: 0,
        rejected: BoundedVec::default(),
    };
    assert_eq!(
        serde_json::to_string(&empty).unwrap(),
        "{\"stored\":0,\"duplicates\":0}"
    );
    assert!(
        serde_json::from_str::<ingest::EventAck>("{\"stored\":0,\"duplicates\":0,\"x\":1}")
            .is_err()
    );
}

#[test]
fn a_health_detail_round_trips_summarises_and_is_optional() {
    use health::{
        AgentStatus, CheckStatus, HealthDetail, MAX_HEALTH_TEXT, ProtectionStatus, SubsystemHealth,
        clip,
    };
    let row = |status| SubsystemHealth {
        name: Text::new("comms").unwrap(),
        status,
        message: None,
        restarts: 0,
    };
    let mut d = HealthDetail {
        native_policies: None,
        state: AgentStatus::Running,
        protection: ProtectionStatus::Protected,
        degraded_reasons: BoundedVec::default(),
        subsystems: BoundedVec::new(vec![row(CheckStatus::Ok)]).unwrap(),
        selftest: None,
    };
    assert_eq!(d.summary(), HealthSummary::Healthy);
    let json = serde_json::to_string(&d).unwrap();
    assert!(json.contains("\"protected\""));
    assert_eq!(serde_json::from_str::<HealthDetail>(&json).unwrap(), d);
    assert!(serde_json::from_str::<HealthDetail>(&json.replace("}]}", "}],\"x\":1}")).is_err());

    d.state = AgentStatus::SafeMode;
    assert_eq!(d.summary(), HealthSummary::Degraded);
    d.state = AgentStatus::Running;
    d.degraded_reasons = BoundedVec::new(vec![Text::new("why").unwrap()]).unwrap();
    assert_eq!(d.summary(), HealthSummary::Degraded);
    d.degraded_reasons = BoundedVec::default();
    d.subsystems = BoundedVec::new(vec![row(CheckStatus::Warn)]).unwrap();
    assert_eq!(d.summary(), HealthSummary::Degraded);
    d.subsystems = BoundedVec::new(vec![row(CheckStatus::Fail)]).unwrap();
    assert_eq!(d.summary(), HealthSummary::Unhealthy);
    d.subsystems = BoundedVec::default();
    d.protection = ProtectionStatus::Unprotected;
    assert_eq!(d.summary(), HealthSummary::Unhealthy);

    assert_eq!(clip::<4>("abcdef").unwrap().as_str(), "abcd");
    assert!(clip::<4>("").is_none());
    assert_eq!(
        clip::<MAX_HEALTH_TEXT>(&"é".repeat(600))
            .unwrap()
            .as_str()
            .chars()
            .count(),
        MAX_HEALTH_TEXT
    );

    // A check-in without `detail` still reads, and one with it round-trips.
    let mut check_in: CheckIn = serde_json::from_str(
        r#"{"agent_version":"0.1.0","uptime_s":1,"trust_version":1,"health":"healthy"}"#,
    )
    .unwrap();
    assert!(check_in.detail.is_none());
    check_in.detail = Some(d);
    let json = serde_json::to_string(&check_in).unwrap();
    assert_eq!(serde_json::from_str::<CheckIn>(&json).unwrap(), check_in);
}

#[cfg(feature = "grpc")]
#[test]
fn native_policy_health_preserves_boundaries_across_check_in_encodings() {
    use prost::Message;
    let mut json = serde_json::json!({
        "state":"running", "protection":"unknown", "subsystems":[], "degraded_reasons":[]
    });
    let empty: health::HealthDetail = serde_json::from_value(json.clone()).unwrap();
    assert!(
        serde_json::to_value(&empty)
            .unwrap()
            .get("native_policies")
            .is_none()
    );
    json["native_policies"] = serde_json::json!({
        "checked_at": "2026-11-24T03:15:22.000000Z", "source": "active_directory",
        "policies": [{
            "id": "a244370e-44c9-4c06-b551-f6016e563076", "name": "Base",
            "last_activation": {"observed_at":"2026-11-21T01:00:00.000000Z", "options":0,
                                "sha256":"5a".repeat(32)}
        }], "omitted": 0
    });
    let typed: health::HealthDetail = serde_json::from_value(json.clone()).unwrap();
    let wire: grpc::HealthDetail =
        serde_json::from_value(serde_json::to_value(&typed).unwrap()).unwrap();
    let decoded = grpc::HealthDetail::decode(wire.encode_to_vec().as_slice()).unwrap();
    let returned: health::HealthDetail =
        serde_json::from_value(serde_json::to_value(decoded).unwrap()).unwrap();
    assert_eq!(returned, typed);
    assert_eq!(empty.summary(), typed.summary());
    let policy = json["native_policies"]["policies"][0].clone();
    json["native_policies"]["policies"] = vec![policy; 65].into();
    assert!(serde_json::from_value::<health::HealthDetail>(json).is_err());
}

#[cfg(feature = "grpc")]
#[test]
fn versioned_check_in_round_trips_full_health_and_delta_patch_presence() {
    use prost::Message as _;
    use serde_json::json;

    let mut report: CheckIn = serde_json::from_value(json!({
        "agent_version": "0.1.0", "uptime_s": 1, "trust_version": 1, "health": "healthy",
        "smbios_uuid": "a244370e-44c9-4c06-b551-f6016e563076", "macs": ["aa:bb:cc:dd:ee:ff"]
    }))
    .unwrap();
    let empty: health::HealthDetail = serde_json::from_value(json!({
        "state": "running", "protection": "protected", "subsystems": []
    }))
    .unwrap();
    let full: health::HealthDetail = serde_json::from_value(json!({
        "state": "degraded", "protection": "unknown", "degraded_reasons": ["inventory"],
        "subsystems": [{"name": "inventory", "status": "warn"}],
        "native_policies": {"checked_at": "2026-11-24T03:15:22.000000Z",
                            "source": "active_directory", "policies": []},
        "selftest": {"ran_at": "2026-11-24T03:15:22.000000Z", "overall": "warn",
                     "checks": [{"name": "inventory", "status": "warn", "duration_ms": 5}]}
    }))
    .unwrap();
    let assert_report = |report: &CheckIn| {
        let wire: grpc::CheckInReport =
            serde_json::from_slice(&serde_json::to_vec(report).unwrap()).unwrap();
        let decoded = grpc::CheckInReport::decode(wire.encode_to_vec().as_slice()).unwrap();
        let received: CheckIn =
            serde_json::from_slice(&serde_json::to_vec(&decoded).unwrap()).unwrap();
        assert_eq!(&received, report);
    };
    report.detail = Some(full.clone());
    report.health_version = Some(1);
    assert_report(&report);
    report.detail = None;
    report.health_version = None;
    // Unchanged, cleared and replaced optional fields must stay distinct on the wire.
    for delta in [
        full.diff(&full, 1),
        full.diff(&empty, 2),
        empty.diff(&full, 3),
    ] {
        report.health_delta = Some(delta);
        assert_report(&report);
    }
}

#[test]
fn renew_request_signs_opens_and_separates_domains() {
    use crate::pki::leaf_key::LeafKey;

    let (key, _) = LeafKey::generate().unwrap();
    let payload = RenewPayload {
        public_key: Base64::new(key.public_key().spki_der().to_vec()).unwrap(),
        key_protection: KeyProtection::Software,
        nonce: Base64::new(vec![7u8; 32]).unwrap(),
        created_at: Timestamp::from_unix_micros(1_764_201_600_000_000).unwrap(),
    };
    let req = RenewRequest::sign(&payload, &key).unwrap();
    let (opened, pubkey) = req.open().unwrap();
    assert_eq!(opened, payload);
    assert_eq!(pubkey, *key.public_key());

    // An enrolment signature over the same payload bytes must NOT pass renewal
    // verification (Domain::Enrol vs Domain::Renew separation).
    let wrong_domain_sig = key.sign_enrolment(req.payload.as_bytes()).unwrap();
    let forged = RenewRequest {
        payload: req.payload.clone(),
        signature: Base64::new(wrong_domain_sig).unwrap(),
    };
    assert_eq!(forged.open().unwrap_err(), WireError::BadProof);

    // Check-in revocation fields are omitted when empty and round-trip when set.
    let nonce = Base64::new(vec![0xAB; 16]).unwrap();
    let resp = CheckInResponse {
        server_time: Timestamp::from_unix_micros(1_764_201_600_000_000).unwrap(),
        policy_version: None,
        bundle_hash: None,
        trust_version: 1,
        next_checkin_s: 60,
        commands: BoundedVec::default(),
        revoked_unlock_nonces: BoundedVec::new(vec![nonce.clone()]).unwrap(),
        update_offer: None,
        revocation_version: 0,
        quarantined: false,
        cli_lockout_reset_id: None,
        release_command: None,
        resync_health: false,
    };
    let raw = serde_json::to_string(&resp).unwrap();
    assert!(raw.contains("revoked_unlock_nonces"), "{raw}");
    assert!(!raw.contains("update_offer"), "{raw}");
    assert_eq!(serde_json::from_str::<CheckInResponse>(&raw).unwrap(), resp);
}

#[test]
fn check_in_update_fields_round_trip_and_omit_when_none() {
    use crate::update::{Arch, UpdateOffer, UpdateReport, UpdateState};

    let ci = CheckIn {
        agent_version: Text::new("0.1.0").unwrap(),
        os_build: None,
        uptime_s: 5,
        policy_version: None,
        bundle_hash: None,
        signature_mode: None,
        policy_status: None,
        trust_version: 1,
        health: HealthSummary::Healthy,
        ips: BoundedVec::default(),
        mode: None,
        identity_room: None,
        detail: None,
        health_version: None,
        health_delta: None,
        confirmed_unlock_revocations: BoundedVec::default(),
        arch: Some(Arch::Aarch64),
        update_report: Some(UpdateReport {
            version: "0.2.0".parse().unwrap(),
            state: UpdateState::Downloading,
            reason: None,
        }),
        smbios_uuid: None,
        macs: BoundedVec::default(),
        confirmed_cli_lockout_reset: None,
        confirmed_release_nonce: None,
        server_roles: BoundedVec::new(vec![ServerRole::Dns, ServerRole::DomainController]).unwrap(),
    };
    let raw = serde_json::to_string(&ci).unwrap();
    assert!(raw.contains("\"arch\":\"aarch64\""), "{raw}");
    assert!(raw.contains("\"update_report\""), "{raw}");
    assert!(
        raw.contains("\"server_roles\":[\"dns\",\"domain_controller\"]"),
        "{raw}"
    );
    assert_eq!(serde_json::from_str::<CheckIn>(&raw).unwrap(), ci);

    let resp = CheckInResponse {
        server_time: Timestamp::from_unix_micros(1_764_201_600_000_000).unwrap(),
        policy_version: None,
        bundle_hash: None,
        trust_version: 1,
        next_checkin_s: 60,
        commands: BoundedVec::default(),
        revoked_unlock_nonces: BoundedVec::default(),
        update_offer: Some(UpdateOffer {
            version: "0.2.0".parse().unwrap(),
            rollout: "019a0000-0000-7000-8000-000000000099".parse().unwrap(),
            percent: 25,
        }),
        revocation_version: 3,
        quarantined: true,
        cli_lockout_reset_id: None,
        release_command: None,
        resync_health: false,
    };
    let raw = serde_json::to_string(&resp).unwrap();
    assert!(raw.contains("\"update_offer\""), "{raw}");
    assert!(raw.contains("\"revocation_version\":3"), "{raw}");
    assert!(raw.contains("\"quarantined\":true"), "{raw}");
    assert!(!raw.contains("resync_health"), "{raw}");
    assert_eq!(serde_json::from_str::<CheckInResponse>(&raw).unwrap(), resp);
    #[cfg(feature = "grpc")]
    {
        use prost::Message as _;
        let wire: grpc::CheckInReply = serde_json::from_str(&raw).unwrap();
        let decoded = grpc::CheckInReply::decode(wire.encode_to_vec().as_slice()).unwrap();
        let received: CheckInResponse =
            serde_json::from_value(serde_json::to_value(decoded).unwrap()).unwrap();
        assert_eq!(received, resp);
    }
}

#[test]
fn reenrol_request_requires_dual_proof_of_possession() {
    let (old_key, _) = LeafKey::generate().unwrap();
    let (new_key, _) = LeafKey::generate().unwrap();
    let (other_key, _) = LeafKey::generate().unwrap();
    let payload = ReenrolPayload {
        device_id: HostId(Uuid7::from_str("019a0000-0000-7000-8000-000000000001").unwrap()),
        expired_serial: Base64::new(vec![0x41, 0x42, 0x43, 0x44]).unwrap(),
        previous_public_key: Base64::new(old_key.public_key().spki_der().to_vec()).unwrap(),
        public_key: Base64::new(new_key.public_key().spki_der().to_vec()).unwrap(),
        key_protection: KeyProtection::Hardware,
        nonce: Base64::new(vec![9; 32]).unwrap(),
        created_at: Timestamp::from_unix_micros(1_795_478_400_000_000).unwrap(),
    };
    let req = ReenrolRequest::sign(&payload, &new_key, &old_key).unwrap();
    let (opened, new_pub, old_pub) = req.open().unwrap();
    assert_eq!(opened, payload);
    assert_eq!(&new_pub, new_key.public_key());
    assert_eq!(&old_pub, old_key.public_key());

    // Wrong previous key fails proof check.
    let bad_prev = ReenrolRequest::sign(&payload, &new_key, &other_key).unwrap();
    assert_eq!(bad_prev.open().unwrap_err(), WireError::BadProof);

    // Wrong new key fails proof check.
    let bad_new = ReenrolRequest::sign(&payload, &other_key, &old_key).unwrap();
    assert_eq!(bad_new.open().unwrap_err(), WireError::BadProof);
}

#[test]
fn health_delta_diffs_applies_and_detects_version_mismatch() {
    use health::{
        AgentStatus, CheckStatus, HealthDeltaError, HealthDetail, ProtectionStatus, SelftestCheck,
        SelftestSummary, SubsystemHealth,
    };
    let row = |name: &str, status: CheckStatus, msg: Option<&str>, restarts: u32| SubsystemHealth {
        name: Text::new(name).unwrap(),
        status,
        message: msg.map(|m| Text::new(m).unwrap()),
        restarts,
    };
    let base = HealthDetail {
        native_policies: None,
        state: AgentStatus::Running,
        protection: ProtectionStatus::Protected,
        degraded_reasons: BoundedVec::default(),
        subsystems: BoundedVec::new(vec![
            row("config", CheckStatus::Ok, None, 0),
            row("comms", CheckStatus::Ok, None, 0),
        ])
        .unwrap(),
        selftest: None,
    };
    let empty_delta = base.diff(&base, 1);
    assert!(empty_delta.is_empty());
    assert_eq!(base.apply_delta(&empty_delta, 1).unwrap(), base);

    let next = HealthDetail {
        native_policies: None,
        state: AgentStatus::Degraded,
        protection: ProtectionStatus::Protected,
        degraded_reasons: BoundedVec::new(vec![Text::new(health::ETW_SESSION_LOST).unwrap()])
            .unwrap(),
        subsystems: BoundedVec::new(vec![
            row("config", CheckStatus::Ok, None, 0),
            row(
                "process-monitor",
                CheckStatus::Warn,
                Some("EtwSessionLost"),
                1,
            ),
        ])
        .unwrap(),
        selftest: Some(SelftestSummary {
            ran_at: Timestamp::from_unix_micros(1_800_000_000_000_000).unwrap(),
            overall: CheckStatus::Warn,
            checks: BoundedVec::new(vec![SelftestCheck {
                name: Text::new("etw_liveness").unwrap(),
                status: CheckStatus::Warn,
                message: Some(Text::new("session restarted").unwrap()),
                duration_ms: 12,
            }])
            .unwrap(),
        }),
    };
    let delta = base.diff(&next, 1);
    assert!(!delta.is_empty());
    assert_eq!(delta.state, Some(AgentStatus::Degraded));
    assert_eq!(delta.protection, None);
    assert_eq!(delta.subsystems_changed.len(), 1);
    assert_eq!(delta.subsystems_removed.len(), 1);
    assert_eq!(delta.subsystems_removed.as_slice()[0].as_str(), "comms");
    let json = serde_json::to_string(&delta).unwrap();
    let decoded: health::HealthDelta = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, delta);
    assert_eq!(base.apply_delta(&decoded, 1).unwrap(), next);
    assert_eq!(
        base.apply_delta(&decoded, 2),
        Err(HealthDeltaError::VersionMismatch)
    );
}

#[test]
fn collect_diagnostics_command_round_trips_and_clamps_limits() {
    use repo::{Command, DiagnosticsRequest, MAX_DIAG_BUNDLE_BYTES, MAX_DIAG_ETL_DURATION_S};
    let id: Uuid7 = "019a0000-0000-7000-8000-000000000042".parse().unwrap();
    let cmd = Command::CollectDiagnostics(DiagnosticsRequest {
        id,
        include_policy: false,
        redact_pii: true,
        include_etl: true,
        etl_duration_s: 9999,
        support_public_key: Some(Base64::new(vec![0x11; 32]).unwrap()),
        max_size: u64::MAX,
        reason: Text::new("incident-123").unwrap(),
        requested_by: Text::new("secops@example").unwrap(),
    });
    let json = serde_json::to_string(&cmd).unwrap();
    assert!(json.contains("\"collect_diagnostics\""), "{json}");
    let decoded: Command = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, cmd);
    assert_eq!(decoded.id(), id);
    let Command::CollectDiagnostics(req) = decoded else {
        panic!("expected CollectDiagnostics");
    };
    assert_eq!(req.size_limit(), MAX_DIAG_BUNDLE_BYTES);
    assert_eq!(req.etl_duration_secs(), MAX_DIAG_ETL_DURATION_S);
}

#[cfg(feature = "local-ipc")]
#[test]
fn fileid_proto_messages_round_trip_deterministically_in_protobuf_and_json() {
    use prost::Message as _;

    let record = fileid_pb::FileIdentityRecord {
        schema: "fileid.v1".to_owned(),
        library_version: "0.1.0".to_owned(),
        size: Some(65_536),
        kind: Some("pe_executable".to_owned()),
        hashes: Some(fileid_pb::FileHashes {
            sha256: Some("a".repeat(64)),
            sha384: Some("b".repeat(96)),
            sha512: Some("c".repeat(128)),
            authenticode_sha256: Some("d".repeat(64)),
            authenticode_sha1: None,
            page_sha256: Some("e".repeat(64)),
            page_sha1: None,
            msi_normalised_sha256: None,
            script_normalised_sha256: None,
        }),
        signing_state: Some("trusted".to_owned()),
        signatures: vec![fileid_pb::FileSignature {
            source: "embedded".to_owned(),
            status: "ok".to_owned(),
            publisher: Some("Example Publisher".to_owned()),
            issuer: Some("Example Root CA".to_owned()),
            leaf_thumbprint: Some("f".repeat(64)),
            root_thumbprint: Some("1".repeat(64)),
            spki_sha256: Some("2".repeat(64)),
            timestamped: true,
        }],
        pe: Some(fileid_pb::PeIdentity {
            machine: Some("x86_64".to_owned()),
            subsystem: Some("windows_gui".to_owned()),
            is_dotnet: false,
            original_filename: Some("app.exe".to_owned()),
            internal_name: Some("app".to_owned()),
            file_description: Some("Example Application".to_owned()),
            product_name: Some("Example Suite".to_owned()),
            company_name: Some("Example Org".to_owned()),
            file_version: Some("1.2.3.4".to_owned()),
            product_version: Some("1.2.3".to_owned()),
        }),
        path: Some(fileid_pb::FilePathInfo {
            full_path: Some(r"C:\Program Files\Example\app.exe".to_owned()),
            directory: Some(r"C:\Program Files\Example".to_owned()),
            file_name: Some("app.exe".to_owned()),
            extension: Some("exe".to_owned()),
            user_writable: false,
        }),
        timestamps: Some(fileid_pb::FileTimestamps {
            created_unix_s: Some(1_760_000_000),
            modified_unix_s: Some(1_760_000_123),
        }),
        errors: vec![],
    };

    let bytes_a = record.encode_to_vec();
    let bytes_b = record.encode_to_vec();
    assert_eq!(bytes_a, bytes_b, "protobuf encoding must be deterministic");
    let decoded = fileid_pb::FileIdentityRecord::decode(bytes_a.as_slice()).unwrap();
    assert_eq!(decoded, record);

    let json = serde_json::to_vec(&record).unwrap();
    let from_json: fileid_pb::FileIdentityRecord = serde_json::from_slice(&json).unwrap();
    assert_eq!(from_json, record);
    assert_eq!(from_json.encode_to_vec(), bytes_a);
}

#[cfg(feature = "grpc")]
#[test]
fn agent_service_command_messages_round_trip_between_json_and_protobuf() {
    use prost::Message as _;

    let batch = commands::CommandBatch {
        commands: BoundedVec::new(vec![commands::CommandEnvelope {
            payload: Base64::new(b"{\"version\":1}".to_vec()).unwrap(),
            signatures: BoundedVec::new(vec![commands::CommandSignature {
                kid: Text::new("9415f6e9651246eca130fb05c0f9c108").unwrap(),
                alg: Text::new("ecdsa-p384-sha384").unwrap(),
                sig: Base64::new(vec![0x5a; 96]).unwrap(),
            }])
            .unwrap(),
        }])
        .unwrap(),
    };
    let json = serde_json::to_vec(&batch).unwrap();
    let proto: grpc::CommandBatch = serde_json::from_slice(&json).unwrap();
    let wire = proto.encode_to_vec();
    assert_eq!(wire, proto.encode_to_vec());
    let decoded_proto = grpc::CommandBatch::decode(wire.as_slice()).unwrap();
    let round_tripped: commands::CommandBatch =
        serde_json::from_slice(&serde_json::to_vec(&decoded_proto).unwrap()).unwrap();
    assert_eq!(round_tripped, batch);

    let ack_batch = commands::CommandAckBatch {
        acks: BoundedVec::new(vec![commands::CommandAck {
            command_id: Uuid7::from_str("019a0000-0000-7000-8000-000000000101").unwrap(),
            status: commands::CommandAckStatus::Executed,
            acknowledged_at: Timestamp::from_unix_micros(1_764_201_600_000_000).unwrap(),
            detail: Some(Text::new("applied").unwrap()),
        }])
        .unwrap(),
    };
    let ack_json = serde_json::to_vec(&ack_batch).unwrap();
    let ack_proto: grpc::CommandAckBatch = serde_json::from_slice(&ack_json).unwrap();
    let ack_wire = ack_proto.encode_to_vec();
    let ack_decoded = grpc::CommandAckBatch::decode(ack_wire.as_slice()).unwrap();
    let ack_back: commands::CommandAckBatch =
        serde_json::from_slice(&serde_json::to_vec(&ack_decoded).unwrap()).unwrap();
    assert_eq!(ack_back, ack_batch);

    let receipt = commands::CommandAckReceipt {
        acknowledged: 1,
        unknown: 0,
    };
    let receipt_proto: grpc::CommandAckReceipt =
        serde_json::from_slice(&serde_json::to_vec(&receipt).unwrap()).unwrap();
    let receipt_wire = receipt_proto.encode_to_vec();
    let receipt_decoded = grpc::CommandAckReceipt::decode(receipt_wire.as_slice()).unwrap();
    let receipt_back: commands::CommandAckReceipt =
        serde_json::from_slice(&serde_json::to_vec(&receipt_decoded).unwrap()).unwrap();
    assert_eq!(receipt_back, receipt);
}
