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

fn base_check_in() -> CheckIn {
    CheckIn {
        agent_version: Text::new("0.1.0").unwrap(),
        os_build: None,
        uptime_s: 42,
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
        arch: None,
        update_report: None,
        smbios_uuid: None,
        macs: BoundedVec::default(),
        confirmed_cli_lockout_reset: None,
        confirmed_release_nonce: None,
        server_roles: BoundedVec::default(),
    }
}

fn base_reply() -> CheckInResponse {
    CheckInResponse {
        server_time: Timestamp::from_unix_micros(1_764_201_600_000_000).unwrap(),
        policy_version: None,
        bundle_hash: None,
        trust_version: 1,
        next_checkin_s: 60,
        commands: BoundedVec::default(),
        revoked_unlock_nonces: BoundedVec::default(),
        update_offer: None,
        revocation_version: 0,
        quarantined: false,
        cli_lockout_reset_id: None,
        release_command: None,
        resync_health: false,
    }
}

#[test]
fn an_enrolment_request_opens_with_its_own_key() {
    let (key, _) = LeafKey::generate().unwrap();
    let request = EnrolRequest::sign(&payload(&key), &key).unwrap();
    let back: EnrolRequest =
        serde_json::from_str(&serde_json::to_string(&request).unwrap()).unwrap();
    let (opened, public) = back.open().unwrap();
    assert_eq!((opened, public), (payload(&key), key.public_key().clone()));
}

#[test]
fn an_enrolment_request_with_a_changed_payload_or_key_is_refused() {
    let ((key, _), (other, _)) = (LeafKey::generate().unwrap(), LeafKey::generate().unwrap());
    let request = EnrolRequest::sign(&payload(&key), &key).unwrap();
    let wrap = |bytes: Vec<u8>| EnrolRequest {
        payload: Base64::new(bytes).unwrap(),
        signature: request.signature.clone(),
    };

    assert_eq!(
        EnrolRequest::sign(&payload(&key), &other)
            .unwrap()
            .open()
            .unwrap_err(),
        WireError::BadProof
    );

    let mut changed = payload(&key);
    changed.code = Text::new("ZZZZZZZZZZZZ").unwrap();
    assert_eq!(
        wrap(serde_json::to_vec(&changed).unwrap())
            .open()
            .unwrap_err(),
        WireError::BadProof
    );
    assert_eq!(
        wrap(b"{}".to_vec()).open().unwrap_err(),
        WireError::Malformed
    );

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
    assert_eq!(
        wrap(serde_json::to_vec(&ed).unwrap()).open().unwrap_err(),
        WireError::Malformed
    );

    let mut bad_key = payload(&key);
    bad_key.public_key = Base64::new(vec![0x30, 0x00]).unwrap();
    assert_eq!(
        wrap(serde_json::to_vec(&bad_key).unwrap())
            .open()
            .unwrap_err(),
        WireError::Malformed
    );
}

#[test]
fn messages_refuse_unknown_fields_and_oversized_values() {
    let long_sig = format!(r#"{{"payload":"","signature":"{}"}}"#, "A".repeat(200));
    for bad in [
        r#"{"payload":"","signature":"","admin":true}"#,
        long_sig.as_str(),
        r#"{"payload":"!!!!","signature":""}"#,
    ] {
        assert!(serde_json::from_str::<EnrolRequest>(bad).is_err());
    }
    assert!(Base64::<2>::new(vec![1, 2, 3]).is_err());
    assert_eq!(
        format!("{:?}", Base64::<4>::new(vec![1]).unwrap()),
        "Base64(1 bytes)"
    );
}

#[test]
fn check_in_round_trips_and_the_interval_is_clamped() {
    let check_in = CheckIn {
        policy_version: Some(3),
        ips: BoundedVec::new(vec![IpAddress::from_str("192.0.2.1").unwrap()]).unwrap(),
        ..base_check_in()
    };
    let json = serde_json::to_string(&check_in).unwrap();
    assert!(
        !json.contains("\"mode\"") && !json.contains("signature_mode"),
        "{json}"
    );
    assert_eq!(serde_json::from_str::<CheckIn>(&json).unwrap(), check_in);

    let with_mode = CheckIn {
        signature_mode: Some(crate::policy_bundle::SignatureMode::Enforce),
        mode: Some(ModeReport {
            mode: crate::events::Mode::Learning,
            status: palisade_policy::mode::ProtectionStatus::Learning,
            until: Some(Timestamp::from_unix_micros(7_200_000_000).unwrap()),
            time_box_held: false,
            class_defaults: None,
        }),
        ..check_in
    };
    let mut val = serde_json::to_value(&with_mode).unwrap();
    assert_eq!(
        (
            &val["signature_mode"],
            &val["mode"]["mode"],
            &val["mode"]["status"]
        ),
        (
            &serde_json::json!("enforce"),
            &serde_json::json!("learning"),
            &serde_json::json!("learning")
        )
    );
    assert!(val["mode"].get("time_box_held").is_none());
    assert_eq!(
        serde_json::from_value::<CheckIn>(val.clone()).unwrap(),
        with_mode
    );
    val["mode"]["extra"] = serde_json::json!(1);
    assert!(serde_json::from_value::<CheckIn>(val).is_err());

    let mut reply = CheckInResponse {
        server_time: Timestamp::from_unix_micros(0).unwrap(),
        next_checkin_s: 0,
        ..base_reply()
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
    assert_eq!(a, code::normalise("ABCD EFGH JKMN").unwrap());
    assert_eq!(a.expose(), "ABCDEFGHJKMN");
    assert_eq!(format!("{a:?}"), "Code([REDACTED])");
    assert_eq!(code::normalise("ABCDEFGHJKM"), Err(CodeError::Length));
    assert_eq!(code::normalise(&"A".repeat(25)), Err(CodeError::Length));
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
    assert_ne!(code::generate(20).unwrap(), code::generate(20).unwrap());
}

#[test]
fn the_stored_hash_depends_on_the_pepper() {
    let c = code::normalise("ABCDEFGHJKMN").unwrap();
    let (p1, p2) = (Pepper::new(&[1; 32]), Pepper::new(&[2; 32]));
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
// Proxy CONNECT & HTTP head
// ---------------------------------------------------------------------------

#[test]
fn connect_requests_name_the_target_and_optional_credentials() {
    assert_eq!(
        proxy::connect_request("palisade.example", 443, None).unwrap(),
        b"CONNECT palisade.example:443 HTTP/1.1\r\nHost: palisade.example:443\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8(
            proxy::connect_request("2001:db8::1", 8444, Some("Basic dXNlcjpwdw==")).unwrap()
        )
        .unwrap(),
        "CONNECT [2001:db8::1]:8444 HTTP/1.1\r\nHost: [2001:db8::1]:8444\r\nProxy-Authorization: Basic dXNlcjpwdw==\r\n\r\n"
    );
    for bad in ["", "a b", "a\r\nX: y", "user@host", "host/path"] {
        assert_eq!(
            proxy::connect_request(bad, 443, None),
            Err(ProxyError::BadTarget),
            "{bad:?}"
        );
    }
    for bad_auth in ["Basic x\r\nInjected: 1", ""] {
        assert_eq!(
            proxy::connect_request("h", 1, Some(bad_auth)),
            Err(ProxyError::BadTarget)
        );
    }
}

#[test]
fn proxy_replies_parse_strictly() {
    let ok = b"HTTP/1.1 200 Connection established\r\nVia: proxy\r\n\r\n\x16\x03";
    let reply = proxy::parse_reply(ok).unwrap();
    assert!(reply.is_open() && reply.status == 200 && &ok[reply.head_len..] == b"\x16\x03");
    assert!(
        proxy::parse_reply(b"HTTP/1.0 200\r\n\r\n")
            .unwrap()
            .is_open()
    );
    let denied = proxy::parse_reply(
        b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n",
    )
    .unwrap();
    assert!(!denied.is_open() && denied.status == 407);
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
    assert_eq!(
        (
            h.status,
            h.retry_after,
            h.content_length,
            h.transfer_encoding
        ),
        (429, Some(30), Some(12), false)
    );
    let h = parse_head(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nRetry-After: Wed, 21 Oct 2026 07:28:00 GMT\r\n\r\n").unwrap();
    assert_eq!(
        (h.transfer_encoding, h.retry_after, h.content_length),
        (true, None, None)
    );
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

// ---------------------------------------------------------------------------
// Ingest, health, renew, reenrol, diagnostics, protobuf
// ---------------------------------------------------------------------------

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
    let (a, b) = (event_json(0), event_json(1));
    let c = event_json(2).replace(&format!(",\"prev_hash\":\"{}\"", "ab".repeat(32)), "");
    let items = ingest::read_batch(&ingest::write_batch([
        a.as_bytes(),
        b.as_bytes(),
        c.as_bytes(),
        b"{\"x\":1}",
    ]))
    .unwrap();
    assert_eq!(items.len(), 4);
    assert!(matches!(&items[0], ingest::Item::Event(e) if e.seq == 0));
    assert_eq!(items[1].seq(), Some(1));
    assert!(matches!(items[2], ingest::Item::Invalid { seq: 2 }));
    assert!(matches!(items[3], ingest::Item::Unreadable) && items[3].seq().is_none());
    assert_eq!(ingest::write_batch(std::iter::empty()), b"{\"events\":[]}");
    let future = event_json(3).replace("\"1.0.0\"", "\"2.0.0\"");
    assert!(matches!(
        ingest::read_batch(&ingest::write_batch([future.as_bytes()])).unwrap()[0],
        ingest::Item::Invalid { seq: 3 }
    ));
}

#[test]
fn an_event_batch_envelope_is_strict_and_bounded() {
    assert_eq!(
        ingest::read_batch(b"{\"events\":[],\"more\":1}").unwrap_err(),
        WireError::Malformed
    );
    assert_eq!(ingest::read_batch(b"[]").unwrap_err(), WireError::Malformed);
    assert_eq!(
        ingest::read_batch(&vec![b' '; ingest::MAX_EVENTS_BODY + 1]).unwrap_err(),
        WireError::TooLarge
    );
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
    let (first, literal_gap) = (event_json(0), event_json(11));
    let linked = event_json(12).replace(
        &"ab".repeat(32),
        &sha256_hex(literal_gap.as_bytes()).to_string(),
    );
    let rows = [first.as_bytes(), literal_gap.as_bytes(), linked.as_bytes()];
    let encoded = encode(&rows).unwrap();
    assert_eq!(expand(&encoded).unwrap(), ingest::write_batch(rows));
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
        assert_eq!(
            expand(format!(r#"{{"chain_v1":[{mask_values}],"sha256":""}}"#).as_bytes()),
            Err(WireError::Malformed)
        );
    }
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

    let mut check_in: CheckIn = serde_json::from_str(
        r#"{"agent_version":"0.1.0","uptime_s":1,"trust_version":1,"health":"healthy"}"#,
    )
    .unwrap();
    assert!(check_in.detail.is_none());
    check_in.detail = Some(d);
    assert_eq!(
        serde_json::from_str::<CheckIn>(&serde_json::to_string(&check_in).unwrap()).unwrap(),
        check_in
    );
}

#[cfg(feature = "grpc")]
fn grpc_round_trip<T, G>(value: &T) -> T
where
    T: serde::Serialize + serde::de::DeserializeOwned,
    G: prost::Message + Default + serde::Serialize + serde::de::DeserializeOwned,
{
    let wire: G = serde_json::from_slice(&serde_json::to_vec(value).unwrap()).unwrap();
    let bytes = wire.encode_to_vec();
    assert_eq!(bytes, wire.encode_to_vec());
    let decoded = G::decode(bytes.as_slice()).unwrap();
    serde_json::from_slice(&serde_json::to_vec(&decoded).unwrap()).unwrap()
}

#[cfg(feature = "grpc")]
#[test]
fn native_policy_health_preserves_boundaries_across_check_in_encodings() {
    let mut json = serde_json::json!({"state":"running", "protection":"unknown", "subsystems":[], "degraded_reasons":[]});
    let empty: health::HealthDetail = serde_json::from_value(json.clone()).unwrap();
    assert!(
        serde_json::to_value(&empty)
            .unwrap()
            .get("native_policies")
            .is_none()
    );
    json["native_policies"] = serde_json::json!({
        "checked_at": "2026-11-24T03:15:22.000000Z", "source": "active_directory",
        "policies": [{"id": "a244370e-44c9-4c06-b551-f6016e563076", "name": "Base",
            "last_activation": {"observed_at":"2026-11-21T01:00:00.000000Z", "options":0, "sha256":"5a".repeat(32)}}],
        "omitted": 0
    });
    let typed: health::HealthDetail = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(grpc_round_trip::<_, grpc::HealthDetail>(&typed), typed);
    assert_eq!(empty.summary(), typed.summary());
    let policy = json["native_policies"]["policies"][0].clone();
    json["native_policies"]["policies"] = vec![policy; 65].into();
    assert!(serde_json::from_value::<health::HealthDetail>(json).is_err());
}

#[cfg(feature = "grpc")]
#[test]
fn versioned_check_in_round_trips_full_health_and_delta_patch_presence() {
    use serde_json::json;
    let mut report: CheckIn = serde_json::from_value(json!({
        "agent_version": "0.1.0", "uptime_s": 1, "trust_version": 1, "health": "healthy",
        "smbios_uuid": "a244370e-44c9-4c06-b551-f6016e563076", "macs": ["aa:bb:cc:dd:ee:ff"]
    }))
    .unwrap();
    let empty: health::HealthDetail = serde_json::from_value(
        json!({"state": "running", "protection": "protected", "subsystems": []}),
    )
    .unwrap();
    let full: health::HealthDetail = serde_json::from_value(json!({
        "state": "degraded", "protection": "unknown", "degraded_reasons": ["inventory"],
        "subsystems": [{"name": "inventory", "status": "warn"}],
        "native_policies": {"checked_at": "2026-11-24T03:15:22.000000Z", "source": "active_directory", "policies": []},
        "selftest": {"ran_at": "2026-11-24T03:15:22.000000Z", "overall": "warn",
                     "checks": [{"name": "inventory", "status": "warn", "duration_ms": 5}]}
    })).unwrap();
    report.detail = Some(full.clone());
    report.health_version = Some(1);
    assert_eq!(grpc_round_trip::<_, grpc::CheckInReport>(&report), report);
    (report.detail, report.health_version) = (None, None);
    for delta in [
        full.diff(&full, 1),
        full.diff(&empty, 2),
        empty.diff(&full, 3),
    ] {
        report.health_delta = Some(delta);
        assert_eq!(grpc_round_trip::<_, grpc::CheckInReport>(&report), report);
    }
}

#[test]
fn renew_request_signs_opens_and_separates_domains() {
    let (key, _) = LeafKey::generate().unwrap();
    let payload = RenewPayload {
        public_key: Base64::new(key.public_key().spki_der().to_vec()).unwrap(),
        key_protection: KeyProtection::Software,
        nonce: Base64::new(vec![7u8; 32]).unwrap(),
        created_at: Timestamp::from_unix_micros(1_764_201_600_000_000).unwrap(),
    };
    let req = RenewRequest::sign(&payload, &key).unwrap();
    assert_eq!(req.open().unwrap(), (payload, key.public_key().clone()));
    let forged = RenewRequest {
        payload: req.payload.clone(),
        signature: Base64::new(key.sign_enrolment(req.payload.as_bytes()).unwrap()).unwrap(),
    };
    assert_eq!(forged.open().unwrap_err(), WireError::BadProof);

    let resp = CheckInResponse {
        revoked_unlock_nonces: BoundedVec::new(vec![Base64::new(vec![0xAB; 16]).unwrap()]).unwrap(),
        ..base_reply()
    };
    let raw = serde_json::to_string(&resp).unwrap();
    assert!(
        raw.contains("revoked_unlock_nonces") && !raw.contains("update_offer"),
        "{raw}"
    );
    assert_eq!(serde_json::from_str::<CheckInResponse>(&raw).unwrap(), resp);
}

#[test]
fn check_in_update_fields_round_trip_and_omit_when_none() {
    use crate::update::{Arch, UpdateOffer, UpdateReport, UpdateState};
    let ci = CheckIn {
        uptime_s: 5,
        arch: Some(Arch::Aarch64),
        update_report: Some(UpdateReport {
            version: "0.2.0".parse().unwrap(),
            state: UpdateState::Downloading,
            reason: None,
        }),
        server_roles: BoundedVec::new(vec![ServerRole::Dns, ServerRole::DomainController]).unwrap(),
        ..base_check_in()
    };
    let raw = serde_json::to_string(&ci).unwrap();
    assert!(
        raw.contains("\"arch\":\"aarch64\"")
            && raw.contains("\"update_report\"")
            && raw.contains("\"server_roles\":[\"dns\",\"domain_controller\"]"),
        "{raw}"
    );
    assert_eq!(serde_json::from_str::<CheckIn>(&raw).unwrap(), ci);

    let resp = CheckInResponse {
        update_offer: Some(UpdateOffer {
            version: "0.2.0".parse().unwrap(),
            rollout: "019a0000-0000-7000-8000-000000000099".parse().unwrap(),
            percent: 25,
        }),
        revocation_version: 3,
        quarantined: true,
        ..base_reply()
    };
    let raw = serde_json::to_string(&resp).unwrap();
    assert!(
        raw.contains("\"update_offer\"")
            && raw.contains("\"revocation_version\":3")
            && raw.contains("\"quarantined\":true")
            && !raw.contains("resync_health"),
        "{raw}"
    );
    assert_eq!(serde_json::from_str::<CheckInResponse>(&raw).unwrap(), resp);
    #[cfg(feature = "grpc")]
    assert_eq!(grpc_round_trip::<_, grpc::CheckInReply>(&resp), resp);
}

#[test]
fn reenrol_request_requires_dual_proof_of_possession() {
    let ((old_key, _), (new_key, _), (other_key, _)) = (
        LeafKey::generate().unwrap(),
        LeafKey::generate().unwrap(),
        LeafKey::generate().unwrap(),
    );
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
    assert_eq!(
        req.open().unwrap(),
        (
            payload.clone(),
            new_key.public_key().clone(),
            old_key.public_key().clone()
        )
    );
    assert_eq!(
        ReenrolRequest::sign(&payload, &new_key, &other_key)
            .unwrap()
            .open()
            .unwrap_err(),
        WireError::BadProof
    );
    assert_eq!(
        ReenrolRequest::sign(&payload, &other_key, &old_key)
            .unwrap()
            .open()
            .unwrap_err(),
        WireError::BadProof
    );
}

#[test]
fn health_delta_diffs_applies_and_detects_version_mismatch() {
    use health::{
        AgentStatus, CheckStatus, HealthDeltaError, HealthDetail, ProtectionStatus, SelftestCheck,
        SelftestSummary, SubsystemHealth,
    };
    let row = |name: &str, status, msg: Option<&str>, restarts| SubsystemHealth {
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
    assert!(empty_delta.is_empty() && base.apply_delta(&empty_delta, 1).unwrap() == base);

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
    assert!(
        !delta.is_empty()
            && delta.state == Some(AgentStatus::Degraded)
            && delta.protection.is_none()
    );
    assert_eq!(
        (
            delta.subsystems_changed.len(),
            delta.subsystems_removed.len(),
            delta.subsystems_removed.as_slice()[0].as_str()
        ),
        (1, 1, "comms")
    );
    let decoded: health::HealthDelta =
        serde_json::from_str(&serde_json::to_string(&delta).unwrap()).unwrap();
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
    assert_eq!((&decoded, decoded.id()), (&cmd, id));
    let Command::CollectDiagnostics(req) = decoded else {
        panic!("expected CollectDiagnostics")
    };
    assert_eq!(
        (req.size_limit(), req.etl_duration_secs()),
        (MAX_DIAG_BUNDLE_BYTES, MAX_DIAG_ETL_DURATION_S)
    );
}

#[cfg(feature = "local-ipc")]
#[test]
fn fileid_proto_messages_round_trip_deterministically_in_protobuf_and_json() {
    use prost::Message as _;
    let s = |v: &str| Some(v.to_owned());
    let record = fileid_pb::FileIdentityRecord {
        schema: "fileid.v1".to_owned(),
        library_version: "0.1.0".to_owned(),
        size: Some(65_536),
        kind: s("pe_executable"),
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
        signing_state: s("trusted"),
        signatures: vec![fileid_pb::FileSignature {
            source: "embedded".to_owned(),
            status: "ok".to_owned(),
            publisher: s("Example Publisher"),
            issuer: s("Example Root CA"),
            leaf_thumbprint: Some("f".repeat(64)),
            root_thumbprint: Some("1".repeat(64)),
            spki_sha256: Some("2".repeat(64)),
            timestamped: true,
        }],
        pe: Some(fileid_pb::PeIdentity {
            machine: s("x86_64"),
            subsystem: s("windows_gui"),
            is_dotnet: false,
            original_filename: s("app.exe"),
            internal_name: s("app"),
            file_description: s("Example Application"),
            product_name: s("Example Suite"),
            company_name: s("Example Org"),
            file_version: s("1.2.3.4"),
            product_version: s("1.2.3"),
        }),
        path: Some(fileid_pb::FilePathInfo {
            full_path: s(r"C:\Program Files\Example\app.exe"),
            directory: s(r"C:\Program Files\Example"),
            file_name: s("app.exe"),
            extension: s("exe"),
            user_writable: false,
        }),
        timestamps: Some(fileid_pb::FileTimestamps {
            created_unix_s: Some(1_760_000_000),
            modified_unix_s: Some(1_760_000_123),
        }),
        errors: vec![],
    };
    let bytes_a = record.encode_to_vec();
    assert_eq!(bytes_a, record.encode_to_vec());
    assert_eq!(
        fileid_pb::FileIdentityRecord::decode(bytes_a.as_slice()).unwrap(),
        record
    );
    let from_json: fileid_pb::FileIdentityRecord =
        serde_json::from_slice(&serde_json::to_vec(&record).unwrap()).unwrap();
    assert_eq!((&from_json, from_json.encode_to_vec()), (&record, bytes_a));
}

#[cfg(feature = "grpc")]
#[test]
fn agent_service_command_messages_round_trip_between_json_and_protobuf() {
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
    assert_eq!(grpc_round_trip::<_, grpc::CommandBatch>(&batch), batch);
    let ack_batch = commands::CommandAckBatch {
        acks: BoundedVec::new(vec![commands::CommandAck {
            command_id: Uuid7::from_str("019a0000-0000-7000-8000-000000000101").unwrap(),
            status: commands::CommandAckStatus::Executed,
            acknowledged_at: Timestamp::from_unix_micros(1_764_201_600_000_000).unwrap(),
            detail: Some(Text::new("applied").unwrap()),
        }])
        .unwrap(),
    };
    assert_eq!(
        grpc_round_trip::<_, grpc::CommandAckBatch>(&ack_batch),
        ack_batch
    );
    let receipt = commands::CommandAckReceipt {
        acknowledged: 1,
        unknown: 0,
    };
    assert_eq!(
        grpc_round_trip::<_, grpc::CommandAckReceipt>(&receipt),
        receipt
    );
}
