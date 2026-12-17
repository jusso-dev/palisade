#![allow(clippy::indexing_slicing)]

use proptest::prelude::*;

use super::*;
use crate::events::Event;
use crate::syslog::{SyslogFormat, SyslogPayload, parse_payload, parse_syslog};

const UUID: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f";

fn event(extra: serde_json::Value) -> Event {
    let mut value = serde_json::json!({
        "schema_version": "1.10.0",
        "event_id": UUID,
        "ts": "2026-11-24T03:15:22.123456Z",
        "clock_synced": true,
        "tenant_id": UUID,
        "host": { "id": UUID, "name": "WS-0001", "ips": ["10.1.2.3"] },
        "seq": 0
    });
    for (k, v) in extra.as_object().unwrap() {
        value[k] = v.clone();
    }
    let event = Event::from_json(&value.to_string()).unwrap();
    event.validate().unwrap();
    event
}

/// The acceptance event: a blocked execution with host, user, file path,
/// SHA-256, rule, policy and outcome.
fn blocked_exec() -> Event {
    event(serde_json::json!({
        "event_type": "exec.decision",
        "category": "execution",
        "action": "execute",
        "outcome": "blocked",
        "severity": 6,
        "mode": "enforce",
        "description": "An executable was blocked.",
        "user": { "name": "alice", "domain": "CORP" },
        "policy": {
            "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60",
            "name": "Workstations",
            "rule_id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e61",
            "rule_name": "Block downloads"
        },
        "process": {
            "pid": 4412,
            "image_path": "C:\\Windows\\explorer.exe",
            "cmdline": "explorer.exe /factory"
        },
        "file": {
            "path": "C:\\Users\\alice\\Downloads\\tool.exe",
            "object_type": "executable",
            "hashes": { "sha256": "ab".repeat(32) },
            "signers": [{ "publisher": "Example Software Ltd" }]
        }
    }))
}

fn network_event() -> Event {
    event(serde_json::json!({
        "event_type": "network.app.decision",
        "category": "network",
        "action": "connect",
        "outcome": "allowed",
        "severity": 2,
        "description": "A connection was allowed.",
        "network": {
            "direction": "outbound",
            "protocol": 6,
            "local_ip": "10.1.2.3",
            "local_port": 50123,
            "remote_ip": "198.51.100.7",
            "remote_port": 443,
            "remote_hostname": "updates.example.test"
        }
    }))
}

fn admin_event() -> Event {
    event(serde_json::json!({
        "event_type": "admin.action",
        "category": "admin_audit",
        "action": "update",
        "outcome": "info",
        "severity": 4,
        "description": "An administrator changed a policy.",
        "admin": {
            "actor": { "kind": "user", "name": "bob@example.test" },
            "source_ip": "192.0.2.10",
            "object_type": "policy",
            "object_name": "Workstations"
        }
    }))
}

/// Every string a hostile actor controls, full of injection attempts.
fn hostile() -> Event {
    let nasty =
        "evil\r\n<13>1 2026-01-01T00:00:00Z forged - - - - x|y=z\\\"]\u{0}\u{85}\u{2028}\tend";
    event(serde_json::json!({
        "event_type": "exec.decision",
        "category": "execution",
        "action": "execute",
        "outcome": "blocked",
        "severity": 9,
        "description": nasty,
        "host": { "id": UUID, "name": nasty },
        "user": { "name": nasty },
        "policy": { "rule_name": nasty, "name": nasty },
        "process": { "image_path": nasty, "cmdline": nasty },
        "file": { "path": nasty, "signers": [{ "publisher": nasty }] }
    }))
}

fn opts(framing: Framing, encoding: Encoding) -> EncodeOptions {
    EncodeOptions {
        framing,
        encoding,
        product_version: "1.2.3".to_owned(),
        ..EncodeOptions::default()
    }
}

fn all_options() -> Vec<EncodeOptions> {
    let mut out = Vec::new();
    for framing in Framing::ALL {
        for encoding in Encoding::ALL {
            out.push(opts(*framing, *encoding));
            if *encoding == Encoding::Leef {
                out.push(EncodeOptions {
                    leef_version: LeefVersion::V1,
                    ..opts(*framing, *encoding)
                });
                out.push(EncodeOptions {
                    leef_delimiter: '^',
                    ..opts(*framing, *encoding)
                });
            }
        }
    }
    out
}

fn received() -> Timestamp {
    Timestamp::parse_utc("2026-11-24T04:00:00Z").unwrap()
}

/// No control character but the LEEF tab, and no Unicode separator.
fn assert_single_record(message: &str) {
    for c in message.chars() {
        assert!(
            c == '\t' || !escape::is_breaking(c),
            "message holds {c:?}: {message:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Golden output
// ---------------------------------------------------------------------------

fn golden(name: &str, text: &str) {
    let mut s = insta::Settings::clone_current();
    s.set_prepend_module_to_snapshot(false);
    s.set_omit_expression(true);
    s.set_snapshot_path("../../tests/snapshots/encode");
    s.bind(|| insta::assert_snapshot!(name, text));
}

#[test]
fn golden_output_for_each_event_and_encoding() {
    let cases = [
        ("exec_blocked", blocked_exec()),
        ("network_allowed", network_event()),
        ("admin_action", admin_event()),
    ];
    for (name, e) in cases {
        for framing in Framing::ALL {
            for encoding in Encoding::ALL {
                let m = encode(&e, &opts(*framing, *encoding)).unwrap();
                assert!(!m.truncated);
                golden(&format!("{name}_{framing}_{encoding}"), &m.message);
            }
        }
        let leef1 = EncodeOptions {
            leef_version: LeefVersion::V1,
            ..opts(Framing::Rfc5424, Encoding::Leef)
        };
        golden(
            &format!("{name}_rfc5424_leef1"),
            &encode(&e, &leef1).unwrap().message,
        );
    }
}

#[test]
fn rfc5424_header_is_exact() {
    let m = encode(&blocked_exec(), &opts(Framing::Rfc5424, Encoding::Json)).unwrap();
    // local0 (16) * 8 + warning (4) = 132.
    assert!(
        m.message.starts_with(
            "<132>1 2026-11-24T03:15:22.123456Z WS-0001 palisade - exec.decision [palisade@32473 type=\"exec.decision\" outcome=\"blocked\" host=\"WS-0001\" severity=\"6\""
        ),
        "{}",
        m.message
    );
}

#[test]
fn rfc3164_header_is_exact() {
    let mut e = blocked_exec();
    e.ts = Timestamp::parse_utc("2026-11-03T04:05:06Z").unwrap();
    let m = encode(&e, &opts(Framing::Rfc3164, Encoding::Kv)).unwrap();
    assert!(
        m.message
            .starts_with("<132>Nov  3 04:05:06 WS-0001 palisade: ts="),
        "{}",
        m.message
    );
}

// ---------------------------------------------------------------------------
// Acceptance: a blocked execution in CEF carries what a SIEM needs.
// ---------------------------------------------------------------------------

#[test]
fn blocked_execution_cef_has_host_user_path_hash_rule_policy_outcome() {
    let m = encode(&blocked_exec(), &opts(Framing::Rfc5424, Encoding::Cef)).unwrap();
    let parsed = parse_syslog(m.message.as_bytes(), received()).unwrap();
    let SyslogPayload::Cef(cef) = parsed.payload else {
        panic!("not CEF: {}", m.message)
    };
    assert_eq!(cef.version, 0);
    assert_eq!(cef.vendor, "Palisade");
    assert_eq!(cef.product, "Palisade");
    assert_eq!(cef.device_version, "1.2.3");
    assert_eq!(
        cef.signature_id,
        EventType::ExecDecision.signature_id().to_string()
    );
    assert_eq!(cef.name, "An executable was blocked.");
    assert_eq!(cef.severity, "6");
    let x = &cef.extensions;
    assert_eq!(x["dvchost"], "WS-0001");
    assert_eq!(x["dvc"], "10.1.2.3");
    assert_eq!(x["duser"], "CORP\\alice");
    assert_eq!(x["filePath"], "C:\\Users\\alice\\Downloads\\tool.exe");
    assert_eq!(x["fname"], "tool.exe");
    assert_eq!(x["fileHash"], "ab".repeat(32));
    assert_eq!(x["fileType"], "executable");
    assert_eq!(
        (x["cs1"].as_str(), x["cs1Label"].as_str()),
        ("Block downloads", "rule")
    );
    assert_eq!(
        (x["cs2"].as_str(), x["cs2Label"].as_str()),
        ("Workstations", "policy")
    );
    assert_eq!(
        (x["cs3"].as_str(), x["cs3Label"].as_str()),
        ("enforce", "mode")
    );
    assert_eq!(x["cs4"], "Example Software Ltd");
    assert_eq!(x["cs6"], "explorer.exe /factory");
    assert_eq!(x["sproc"], "explorer.exe");
    assert_eq!(x["spid"], "4412");
    assert_eq!(x["outcome"], "blocked");
    assert_eq!(x["act"], "execute");
    assert_eq!(x["externalId"], UUID);
    assert_eq!(x["rt"], "1795490122123");
    assert_eq!(x["msg"], "An executable was blocked.");
}

#[test]
fn network_cef_and_leef_carry_endpoints() {
    let e = network_event();
    let cef = encode(&e, &opts(Framing::Rfc5424, Encoding::Cef)).unwrap();
    let SyslogPayload::Cef(cef) = parse_syslog(cef.message.as_bytes(), received())
        .unwrap()
        .payload
    else {
        panic!()
    };
    let x = &cef.extensions;
    assert_eq!(
        (
            x["src"].as_str(),
            x["spt"].as_str(),
            x["dst"].as_str(),
            x["dpt"].as_str()
        ),
        ("10.1.2.3", "50123", "198.51.100.7", "443")
    );
    assert_eq!(x["proto"], "tcp");
    assert_eq!(x["dhost"], "updates.example.test");

    let leef = encode(&e, &opts(Framing::Rfc5424, Encoding::Leef)).unwrap();
    let SyslogPayload::Leef(leef) = parse_syslog(leef.message.as_bytes(), received())
        .unwrap()
        .payload
    else {
        panic!()
    };
    let a = &leef.attributes;
    assert_eq!(leef.version, "2.0");
    assert_eq!(leef.event_id, "network.app.decision");
    assert_eq!(a["src"], "10.1.2.3");
    assert_eq!(a["dst"], "198.51.100.7");
    assert_eq!(a["dstPort"], "443");
    assert_eq!(a["proto"], "tcp");
    assert_eq!(a["resource"], "updates.example.test");
    assert_eq!(a["sev"], "2");
}

#[test]
fn inbound_network_swaps_source_and_destination() {
    let mut e = network_event();
    e.network.as_mut().unwrap().direction = Some(crate::events::Direction::Inbound);
    let f = facts(&e);
    assert_eq!(f.src_ip.as_deref(), Some("198.51.100.7"));
    assert_eq!(f.dst_ip.as_deref(), Some("10.1.2.3"));
    assert_eq!(f.dst_port, Some(50123));
}

#[test]
fn leef_attributes_round_trip_for_blocked_exec() {
    for version in [LeefVersion::V1, LeefVersion::V2] {
        let o = EncodeOptions {
            leef_version: version,
            ..opts(Framing::Rfc3164, Encoding::Leef)
        };
        let m = encode(&blocked_exec(), &o).unwrap();
        let SyslogPayload::Leef(leef) = parse_syslog(m.message.as_bytes(), received())
            .unwrap()
            .payload
        else {
            panic!("{}", m.message)
        };
        let a = &leef.attributes;
        assert_eq!(leef.version, version.as_str());
        assert_eq!(a["cat"], "execution");
        assert_eq!(a["sev"], "6");
        assert_eq!(a["devTime"], "2026-11-24T03:15:22.123Z");
        assert_eq!(a["srcHostName"], "WS-0001");
        assert_eq!(a["usrName"], "CORP\\alice");
        assert_eq!(a["filePath"], "C:\\Users\\alice\\Downloads\\tool.exe");
        assert_eq!(a["fileName"], "tool.exe");
        assert_eq!(a["fileHash"], "ab".repeat(32));
        assert_eq!(a["policy"], "Workstations");
        assert_eq!(a["ruleName"], "Block downloads");
        assert_eq!(a["identSrc"], "10.1.2.3");
        assert_eq!(a["palisade_cmdline"], "explorer.exe /factory");
    }
}

#[test]
fn leef_custom_delimiter_round_trips() {
    let o = EncodeOptions {
        leef_delimiter: '^',
        ..opts(Framing::Rfc5424, Encoding::Leef)
    };
    let m = encode(&blocked_exec(), &o).unwrap();
    assert!(
        m.message.contains("|exec.decision|^|devTime="),
        "{}",
        m.message
    );
    let SyslogPayload::Leef(leef) = parse_syslog(m.message.as_bytes(), received())
        .unwrap()
        .payload
    else {
        panic!()
    };
    assert_eq!(leef.attributes["ruleName"], "Block downloads");
}

#[test]
fn admin_audit_maps_actor_and_resource() {
    let m = encode(&admin_event(), &opts(Framing::Rfc5424, Encoding::Cef)).unwrap();
    let SyslogPayload::Cef(cef) = parse_syslog(m.message.as_bytes(), received())
        .unwrap()
        .payload
    else {
        panic!()
    };
    assert_eq!(cef.extensions["suser"], "bob@example.test");
    assert_eq!(cef.extensions["src"], "192.0.2.10");
    assert_eq!(cef.extensions["cat"], "admin_audit");
}

#[test]
fn json_body_is_the_canonical_event() {
    let e = blocked_exec();
    let m = encode(&e, &opts(Framing::Rfc5424, Encoding::Json)).unwrap();
    let parsed = parse_syslog(m.message.as_bytes(), received()).unwrap();
    assert_eq!(parsed.format, SyslogFormat::Rfc5424);
    assert_eq!(parsed.raw_message, e.to_canonical_json().unwrap());
    assert_eq!(Event::from_json(&parsed.raw_message).unwrap(), e);
    let sd = &parsed.structured_data[0];
    assert_eq!(sd.id, "palisade@32473");
    assert_eq!(sd.params["type"], "exec.decision");
    assert_eq!(sd.params["outcome"], "blocked");
    assert_eq!(sd.params["host"], "WS-0001");
    assert_eq!(parsed.msg_id.as_deref(), Some("exec.decision"));
    assert_eq!(parsed.app_name.as_deref(), Some("palisade"));
    assert_eq!(parsed.facility, 16);
    assert_eq!(parsed.severity, 4);
}

#[test]
fn structured_data_can_be_turned_off_and_pen_set() {
    let o = EncodeOptions {
        structured_data: false,
        ..opts(Framing::Rfc5424, Encoding::Json)
    };
    let m = encode(&blocked_exec(), &o).unwrap();
    assert!(m.message.contains(" exec.decision - {"), "{}", m.message);
    let o = EncodeOptions {
        pen: 99999,
        ..opts(Framing::Rfc5424, Encoding::Json)
    };
    let m = encode(&blocked_exec(), &o).unwrap();
    assert!(m.message.contains("[palisade@99999 "));
}

#[test]
fn kv_body_parses_as_pairs() {
    let m = encode(&blocked_exec(), &opts(Framing::Rfc5424, Encoding::Kv)).unwrap();
    let SyslogPayload::KeyValue(kv) = parse_syslog(m.message.as_bytes(), received())
        .unwrap()
        .payload
    else {
        panic!("{}", m.message)
    };
    assert_eq!(kv["event_type"], "exec.decision");
    assert_eq!(kv["outcome"], "blocked");
    assert_eq!(kv["cmdline"], "explorer.exe /factory");
    assert_eq!(kv["sha256"], "ab".repeat(32));
}

// ---------------------------------------------------------------------------
// Severity and facility
// ---------------------------------------------------------------------------

#[test]
fn severity_mapping_table() {
    let table: [(u8, u8, u8, u8); 11] = [
        (0, 7, 0, 1),
        (1, 6, 1, 1),
        (2, 6, 2, 2),
        (3, 6, 3, 3),
        (4, 5, 4, 4),
        (5, 5, 5, 5),
        (6, 4, 6, 6),
        (7, 4, 7, 7),
        (8, 3, 8, 8),
        (9, 2, 9, 9),
        (10, 1, 10, 10),
    ];
    for (canonical, syslog, cef, leef) in table {
        let s = Severity::new(canonical).unwrap();
        assert_eq!(
            (syslog_severity(s), cef_severity(s), leef_severity(s)),
            (syslog, cef, leef),
            "severity {canonical}"
        );
    }
}

#[test]
fn facility_codes_and_names() {
    assert_eq!(Facility::ALL.len(), 24);
    for (i, f) in Facility::ALL.iter().enumerate() {
        assert_eq!(usize::from(f.code()), i);
        assert_eq!(f.as_str().parse::<Facility>().unwrap(), *f);
    }
    assert_eq!(Facility::Local0.code(), 16);
    assert_eq!(Facility::User.code(), 1);
    assert_eq!(priority(Facility::Local7, Severity::new(0).unwrap()), 191);
    assert_eq!(priority(Facility::Kern, Severity::MAX), 1);
    assert!("nonsense".parse::<Facility>().is_err());
    assert_eq!("RFC5424".parse::<Framing>().unwrap(), Framing::Rfc5424);
    assert_eq!(
        "lf".parse::<StreamFraming>().unwrap(),
        StreamFraming::NonTransparent
    );
}

#[test]
fn every_event_type_has_a_unique_signature_id() {
    let mut ids: Vec<u32> = EventType::ALL.iter().map(|t| t.signature_id()).collect();
    let n = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), n);
    assert_eq!(EventType::ExecDecision.signature_id(), 1001);
}

// ---------------------------------------------------------------------------
// Injection and escaping
// ---------------------------------------------------------------------------

#[test]
fn hostile_values_never_break_the_record_or_forge_fields() {
    let e = hostile();
    for o in all_options() {
        let m = encode(&e, &o).unwrap();
        assert_single_record(&m.message);
        let parsed = parse_syslog(m.message.as_bytes(), received())
            .unwrap_or_else(|err| panic!("{o:?}: {err}: {}", m.message));
        assert_eq!(parsed.app_name.as_deref(), Some("palisade"), "{o:?}");
        match (o.encoding, &parsed.payload) {
            (Encoding::Cef, SyslogPayload::Cef(cef)) => {
                assert_eq!(cef.vendor, "Palisade");
                assert_eq!(cef.severity, "9");
                assert_eq!(
                    cef.signature_id,
                    EventType::ExecDecision.signature_id().to_string()
                );
                // The forged `y=z` stays inside the value.
                assert!(!cef.extensions.contains_key("y"), "{:?}", cef.extensions);
                assert!(cef.extensions["cs6"].contains("x|y=z\\"));
                assert!(cef.extensions["cs6"].contains('\n'));
            }
            (Encoding::Leef, SyslogPayload::Leef(leef)) => {
                assert_eq!(leef.vendor, "Palisade");
                assert_eq!(leef.event_id, "exec.decision");
                assert_eq!(leef.attributes["sev"], "9");
            }
            (Encoding::Json, _) => {
                let body = &parsed.raw_message;
                let back = Event::from_json(body).unwrap();
                assert_eq!(back, e);
            }
            (Encoding::Kv, SyslogPayload::KeyValue(kv)) => {
                assert_eq!(kv["event_type"], "exec.decision");
                assert_eq!(kv["severity"], "9");
            }
            (enc, other) => panic!("{enc}: unexpected payload {other:?}"),
        }
        if o.framing == Framing::Rfc5424 {
            assert_eq!(parsed.msg_id.as_deref(), Some("exec.decision"));
            assert_eq!(parsed.structured_data.len(), 1);
            assert_eq!(parsed.structured_data[0].params["type"], "exec.decision");
            assert_eq!(parsed.structured_data[0].params["outcome"], "blocked");
            assert!(parsed.structured_data[0].params["host"].starts_with("evil  <13>1"));
        } else {
            assert_eq!(parsed.format, SyslogFormat::Rfc3164);
        }
    }
}

#[test]
fn cef_extension_values_round_trip_through_the_parser() {
    for v in [
        "a=b",
        "c\\d",
        "multi\nline\r",
        "pipes|are|fine",
        "trailing\\",
    ] {
        let ext = format!("k={} z=1", escape::cef_ext_value(v));
        let SyslogPayload::Cef(cef) = parse_payload(&format!("CEF:0|V|P|1|1|n|1|{ext}")).unwrap()
        else {
            panic!()
        };
        assert_eq!(cef.extensions["k"], v);
        assert_eq!(cef.extensions["z"], "1");
    }
}

#[test]
fn cef_header_values_round_trip_through_the_parser() {
    let v = "a|b\\c";
    let line = format!("CEF:0|V|P|1|1|{}|1|", escape::cef_header(v));
    let SyslogPayload::Cef(cef) = parse_payload(&line).unwrap() else {
        panic!()
    };
    assert_eq!(cef.name, v);
}

// ---------------------------------------------------------------------------
// Size
// ---------------------------------------------------------------------------

fn long_cmdline_event(len: usize) -> Event {
    let mut e = blocked_exec();
    e.process.as_mut().unwrap().cmdline = Some(LongText::new("x".repeat(len)).unwrap());
    e
}

#[test]
fn long_cmdline_is_truncated_first_and_marked() {
    let e = long_cmdline_event(20_000);
    for o in all_options() {
        let o = EncodeOptions {
            max_bytes: DEFAULT_MAX_UDP_BYTES,
            ..o
        };
        let m = encode(&e, &o).unwrap();
        assert!(m.truncated, "{o:?}");
        assert!(m.message.len() <= DEFAULT_MAX_UDP_BYTES, "{o:?}");
        assert!(m.message.contains(TRUNCATION_MARKER), "{o:?}");
        assert_single_record(&m.message);
        let parsed = parse_syslog(m.message.as_bytes(), received()).unwrap();
        match (o.framing, o.encoding, &parsed.payload) {
            (_, Encoding::Cef, SyslogPayload::Cef(cef)) => {
                assert_eq!(cef.extensions["cn1"], "1");
                assert_eq!(cef.extensions["cn1Label"], "truncated");
                // The rest of the event survives.
                assert_eq!(cef.extensions["fileHash"], "ab".repeat(32));
            }
            (_, Encoding::Leef, SyslogPayload::Leef(leef)) => {
                assert_eq!(leef.attributes["palisade_truncated"], "true");
            }
            (_, Encoding::Kv, SyslogPayload::KeyValue(kv)) => {
                assert_eq!(kv["truncated"], "true");
            }
            (_, Encoding::Json, _) => {
                let back = Event::from_json(&parsed.raw_message).unwrap();
                let cmd = back.process.unwrap().cmdline.unwrap();
                assert!(cmd.as_str().ends_with(TRUNCATION_MARKER));
            }
            other => panic!("{other:?}"),
        }
        if o.framing == Framing::Rfc5424 {
            assert_eq!(parsed.structured_data[0].params["truncated"], "true");
        }
    }
}

#[test]
fn stream_limit_keeps_a_cmdline_that_fits() {
    let e = long_cmdline_event(20_000);
    let m = encode(&e, &opts(Framing::Rfc5424, Encoding::Cef)).unwrap();
    assert!(!m.truncated);
    assert!(m.message.len() > DEFAULT_MAX_UDP_BYTES);
}

#[test]
fn hard_cut_when_nothing_long_can_be_dropped() {
    // A long description cannot be shortened field by field.
    let mut e = blocked_exec();
    e.description = crate::events::Description::new("d".repeat(1024)).unwrap();
    e.file.as_mut().unwrap().path = Some(LongText::new("p".repeat(30_000)).unwrap());
    let o = EncodeOptions {
        max_bytes: MIN_MESSAGE_BYTES,
        ..opts(Framing::Rfc5424, Encoding::Cef)
    };
    let m = encode(&e, &o).unwrap();
    assert!(m.truncated);
    assert!(m.message.len() <= MIN_MESSAGE_BYTES);
    assert!(!m.message.ends_with('\\'));
    assert!(m.message.contains("truncated=\"true\""));
    let parsed = parse_syslog(m.message.as_bytes(), received()).unwrap();
    assert!(matches!(parsed.payload, SyslogPayload::Cef(_)));
}

#[test]
fn cef_hard_cut_preserves_all_seven_header_fields_with_escaped_host_and_name() {
    // Regression test for #653: a long backslash-heavy host name and
    // description expanded during RFC 5424 SD and CEF header escaping,
    // causing hard_cut at MIN_MESSAGE_BYTES to slice through the CEF name
    // before the 6th and 7th `|` header delimiters.
    for filler in ["\\", "|", "😀"] {
        let mut e = blocked_exec();
        let long = filler.repeat(200);
        e.description = crate::events::Description::new(long.clone()).unwrap();
        e.host.name = Some(crate::events::Name::new(long).unwrap());
        let o = EncodeOptions {
            max_bytes: MIN_MESSAGE_BYTES,
            ..opts(Framing::Rfc5424, Encoding::Cef)
        };
        let m = encode(&e, &o).unwrap();
        assert!(m.truncated);
        assert!(m.message.len() <= MIN_MESSAGE_BYTES);
        assert_single_record(&m.message);
        let parsed = parse_syslog(m.message.as_bytes(), received())
            .unwrap_or_else(|err| panic!("filler={filler:?}: {err}: {}", m.message));
        assert_eq!(parsed.facility, o.facility.code());
        assert_eq!(parsed.app_name.as_deref(), Some("palisade"));
        assert_eq!(parsed.msg_id.as_deref(), Some("exec.decision"));
        let SyslogPayload::Cef(cef) = parsed.payload else {
            panic!("not CEF: {}", m.message)
        };
        assert_eq!(cef.version, 0);
        assert_eq!(cef.vendor, "Palisade");
        assert_eq!(cef.product, "Palisade");
        assert_eq!(cef.severity, "6");
    }
}

#[test]
fn options_are_validated() {
    let bad = [
        EncodeOptions {
            max_bytes: 10,
            ..EncodeOptions::default()
        },
        EncodeOptions {
            leef_delimiter: '=',
            ..EncodeOptions::default()
        },
        EncodeOptions {
            leef_delimiter: '\n',
            ..EncodeOptions::default()
        },
        EncodeOptions {
            app_name: " ".to_owned(),
            ..EncodeOptions::default()
        },
        EncodeOptions {
            pen: 0,
            ..EncodeOptions::default()
        },
    ];
    for o in bad {
        assert!(encode(&blocked_exec(), &o).is_err(), "{o:?}");
    }
}

// ---------------------------------------------------------------------------
// Stream framing and filters
// ---------------------------------------------------------------------------

#[test]
fn stream_framing() {
    assert_eq!(
        frame_for_stream("<1>1 hé", StreamFraming::OctetCounting),
        b"8 <1>1 h\xc3\xa9".to_vec()
    );
    assert_eq!(
        frame_for_stream("abc", StreamFraming::NonTransparent),
        b"abc\n".to_vec()
    );
}

#[test]
fn filters() {
    let e = blocked_exec();
    assert!(Filter::default().matches(&e));
    let only_admin = Filter {
        categories: vec![Category::AdminAudit],
        ..Filter::default()
    };
    assert!(!only_admin.matches(&e));
    assert!(only_admin.matches(&admin_event()));
    let no_admin = Filter {
        exclude_categories: vec![Category::AdminAudit],
        ..Filter::default()
    };
    assert!(no_admin.matches(&e));
    assert!(!no_admin.matches(&admin_event()));
    let severe = Filter {
        min_severity: Severity::new(7),
        ..Filter::default()
    };
    assert!(!severe.matches(&e));
    assert!(severe.matches(&hostile()));
    let blocked = Filter {
        outcomes: vec![Outcome::Blocked],
        event_types: vec![EventType::ExecDecision],
        ..Filter::default()
    };
    assert!(blocked.matches(&e));
    assert!(!blocked.matches(&network_event()));
    let tenant = Filter {
        tenants: vec![TenantId(
            Uuid7::from_str("01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60").unwrap(),
        )],
        ..Filter::default()
    };
    assert!(!tenant.matches(&e));
    let mut grouped = e.clone();
    grouped.host.groups =
        BoundedVec::new(vec![crate::events::Name::new("Servers").unwrap()]).unwrap();
    let groups = Filter {
        groups: vec!["Servers".to_owned()],
        ..Filter::default()
    };
    assert!(!groups.matches(&e));
    assert!(groups.matches(&grouped));
}

#[test]
fn synthetic_event_is_valid_and_encodes() {
    let id = Uuid7::from_str(UUID).unwrap();
    let e = synthetic_event(TenantId(id), HostId(id), id, received()).unwrap();
    for o in all_options() {
        assert!(!encode(&e, &o).unwrap().truncated);
    }
}

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Any event, any options: one record, within the limit, parsed back by
    /// the inbound parser with the same priority and event type.
    #[test]
    fn any_event_encodes_to_one_parseable_record(
        e in crate::events::arbitrary::event(),
        which in 0usize..14,
        max in prop_oneof![Just(MIN_MESSAGE_BYTES), Just(DEFAULT_MAX_UDP_BYTES), Just(DEFAULT_MAX_STREAM_BYTES)],
    ) {
        let options = all_options();
        let o = EncodeOptions { max_bytes: max, ..options[which % options.len()].clone() };
        let m = encode(&e, &o).unwrap();
        prop_assert!(m.message.len() <= max);
        assert_single_record(&m.message);
        // The inbound parser accepts at most 16 KiB.
        if m.message.len() <= crate::syslog::MAX_SYSLOG_BYTES {
            // RFC 3164 carries no year, so the parser borrows the received
            // year; a leap year keeps a generated 29 February parseable.
            let leap_received = Timestamp::parse_utc("2028-06-01T00:00:00Z").unwrap();
            let parsed = parse_syslog(m.message.as_bytes(), leap_received).unwrap();
            prop_assert_eq!(parsed.facility, o.facility.code());
            prop_assert_eq!(parsed.severity, syslog_severity(e.severity));
            prop_assert_eq!(parsed.app_name.as_deref(), Some("palisade"));
            if o.framing == Framing::Rfc5424 {
                // RFC 5424 §6.2.7 caps MSGID at 32 PRINTUSASCII bytes.
                let expected_msg_id = escape::header_token(e.event_type.as_str(), 32);
                prop_assert_eq!(parsed.msg_id.as_deref(), Some(expected_msg_id.as_str()));
            }
            if o.encoding == Encoding::Json && !m.truncated {
                prop_assert_eq!(Event::from_json(&parsed.raw_message).unwrap(), e);
            }
        }
    }

    /// The escaping functions never emit a breaking character, whatever the
    /// input, and the CEF extension escape round-trips.
    #[test]
    fn escapes_are_total_and_safe(s in "\\PC*|[\\x00-\\x7f\\u{85}\\u{2028}\\u{2029}]*") {
        for out in [
            escape::clean_text(&s),
            escape::header_token(&s, 255),
            escape::rfc3164_host(&s),
            escape::rfc3164_tag(&s),
            escape::sd_param_value(&s),
            escape::cef_header(&s),
            escape::cef_ext_value(&s),
            escape::leef_value(&s, '\t'),
            escape::kv_value(&s),
        ] {
            prop_assert!(!out.chars().any(escape::is_breaking), "{:?}", out);
        }
        let ext = format!("k={} z=1", escape::cef_ext_value(&s));
        if let Ok(SyslogPayload::Cef(cef)) = parse_payload(&format!("CEF:0|V|P|1|1|n|1|{ext}")) {
            // Breaking characters other than CR and LF become spaces; the
            // parser trims trailing spaces.
            let expected: String = s
                .chars()
                .map(|c| if c != '\n' && c != '\r' && escape::is_breaking(c) { ' ' } else { c })
                .collect();
            let expected = expected
                .trim_end_matches(|c: char| c.is_whitespace() && c != '\n' && c != '\r');
            prop_assert_eq!(cef.extensions["k"].as_str(), expected);
        }
    }
}
