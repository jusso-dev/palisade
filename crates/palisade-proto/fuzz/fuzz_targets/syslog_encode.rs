//! Fuzzes the outbound syslog encoders and their escaping (#198).
//!
//! The input is split into a hostile string and option bits. The string is
//! fed to every escaping function and, through every event field a sender
//! controls, to every encoder. No output may contain a line break or other
//! control character (except the LEEF tab delimiter), every message must fit
//! the configured size, and every message must parse back with the inbound
//! parser under the same priority and event type.
#![no_main]

use libfuzzer_sys::fuzz_target;
use palisade_proto::encode::{
    EncodeOptions, Encoding, Framing, LeefVersion, MIN_MESSAGE_BYTES, encode, escape,
};
use palisade_proto::events::{Event, Timestamp};
use palisade_proto::syslog::parse_syslog;

fn breaks(s: &str, allow_tab: bool) -> bool {
    s.chars()
        .any(|c| escape::is_breaking(c) && !(allow_tab && c == '\t'))
}

fn event(text: &str) -> Option<Event> {
    let short: String = text.chars().take(200).collect();
    let mut v = serde_json::json!({
        "schema_version": "1.10.0",
        "event_id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f",
        "event_type": "exec.decision",
        "category": "execution",
        "action": "execute",
        "outcome": "blocked",
        "severity": 6,
        "description": if short.is_empty() { "x".to_owned() } else { short.clone() },
        "ts": "2026-11-24T03:15:22.123456Z",
        "clock_synced": true,
        "tenant_id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f",
        "host": { "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f" },
        "seq": 0,
        "file": {}
    });
    if !text.is_empty() {
        v["host"]["name"] = serde_json::json!(short);
        v["user"] = serde_json::json!({ "name": short });
        v["policy"] = serde_json::json!({ "rule_name": short, "name": short });
        v["process"] = serde_json::json!({ "image_path": text, "cmdline": text });
        v["file"] = serde_json::json!({ "path": text, "signers": [{ "publisher": short }] });
    }
    Event::from_json(&v.to_string()).ok()
}

fuzz_target!(|data: &[u8]| {
    let Some((&bits, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    for out in [
        escape::clean_text(text),
        escape::header_token(text, 255),
        escape::rfc3164_host(text),
        escape::rfc3164_tag(text),
        escape::sd_param_value(text),
        escape::cef_header(text),
        escape::cef_ext_value(text),
        escape::leef_value(text, '\t'),
        escape::kv_value(text),
    ] {
        assert!(!breaks(&out, false), "{out:?}");
    }
    let Some(e) = event(text) else {
        return;
    };
    let opts = EncodeOptions {
        framing: if bits & 1 == 0 {
            Framing::Rfc5424
        } else {
            Framing::Rfc3164
        },
        encoding: match (bits >> 1) & 3 {
            0 => Encoding::Json,
            1 => Encoding::Cef,
            2 => Encoding::Leef,
            _ => Encoding::Kv,
        },
        leef_version: if bits & 8 == 0 {
            LeefVersion::V2
        } else {
            LeefVersion::V1
        },
        leef_delimiter: if bits & 16 == 0 { '\t' } else { '^' },
        structured_data: bits & 32 == 0,
        max_bytes: if bits & 64 == 0 {
            MIN_MESSAGE_BYTES
        } else {
            8 * 1024
        },
        ..EncodeOptions::default()
    };
    let m = encode(&e, &opts).unwrap();
    assert!(m.message.len() <= opts.max_bytes);
    assert!(!breaks(&m.message, true), "{:?}", m.message);
    let now = Timestamp::parse_utc("2026-11-24T04:00:00Z").unwrap();
    let parsed = parse_syslog(m.message.as_bytes(), now).unwrap();
    assert_eq!(parsed.facility, opts.facility.code());
    assert_eq!(parsed.app_name.as_deref(), Some("palisade"));
    if opts.framing == Framing::Rfc5424 {
        assert_eq!(parsed.msg_id.as_deref(), Some("exec.decision"));
    }
});
