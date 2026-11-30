//! Fuzzes the inbound syslog (RFC 5424, RFC 3164, CEF, LEEF, key=value) parser
//! and canonical network event normaliser (#207). No input may panic, and every
//! normalised event must satisfy `Event::validate()`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use palisade_proto::events::{Host, HostId, Labels, TenantId, Timestamp, Uuid7};
use palisade_proto::mapping::Envelope;
use palisade_proto::syslog::{CidrPrefix, normalize_network_event, parse_syslog};

fn uuid(n: u8) -> Uuid7 {
    let mut b = [n; 16];
    b[6] = 0x70;
    b[8] = 0x80;
    Uuid7::from_bytes(b).unwrap()
}

fuzz_target!(|data: &[u8]| {
    let now = Timestamp::parse_utc("2026-11-30T12:00:00Z").unwrap();
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = CidrPrefix::parse(text);
    }
    if let Ok(msg) = parse_syslog(data, now) {
        let env = Envelope {
            event_id: uuid(1),
            tenant_id: TenantId(uuid(2)),
            host: Host {
                id: HostId(uuid(3)),
                name: None,
                fqdn: None,
                domain: None,
                os: None,
                os_build: None,
                arch: None,
                agent_version: None,
                ips: Default::default(),
                groups: Default::default(),
            },
            seq: 0,
            prev_hash: None,
            clock_synced: true,
            ts_agent_monotonic: None,
            clock_skew_ms: None,
            labels: Labels::default(),
        };
        if let Ok(ev) = normalize_network_event(&msg, &env, now) {
            assert!(ev.validate().is_ok());
        }
    }
});
