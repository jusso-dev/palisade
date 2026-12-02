//! Fuzzes the inbound syslog (RFC 5424, RFC 3164, CEF, LEEF, key=value,
//! configurable per-source regex/key=value profiles) parser and canonical
//! network event normaliser (#207). No input may panic, and every normalised
//! event must satisfy `Event::validate()`.
#![no_main]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use palisade_proto::events::{Host, HostId, Labels, TenantId, Timestamp, Uuid7};
use palisade_proto::mapping::Envelope;
use palisade_proto::syslog::{
    CidrAllowlist, CidrPrefix, SourceParserKind, SourceParserProfile, SourceParserRegistry,
    normalize_network_event, normalize_network_event_with_profiles, parse_delimited_kv_pairs,
    parse_syslog,
};

fn uuid(n: u8) -> Uuid7 {
    let mut b = [n; 16];
    b[6] = 0x70;
    b[8] = 0x80;
    Uuid7::from_bytes(b).unwrap()
}

fn default_profiles() -> &'static SourceParserRegistry {
    static PROFILES: OnceLock<SourceParserRegistry> = OnceLock::new();
    PROFILES.get_or_init(|| {
        SourceParserRegistry::compile(&[
            SourceParserProfile {
                name: "fuzz-regex".to_owned(),
                source_cidrs: CidrAllowlist::default(),
                app_name: Some("edgefw".to_owned()),
                hostname: None,
                kind: SourceParserKind::Regex {
                    pattern: r"(?P<act>DENY|ALLOW)\s+(?P<proto>TCP|UDP)\s+(?P<src>[0-9.]+):(?P<spt>\d+)\s+->\s+(?P<dst>[0-9.]+):(?P<dpt>\d+)".to_owned(),
                    field_map: BTreeMap::new(),
                },
            },
            SourceParserProfile {
                name: "fuzz-kv".to_owned(),
                source_cidrs: CidrAllowlist::default(),
                app_name: Some("proxy".to_owned()),
                hostname: None,
                kind: SourceParserKind::KeyValue {
                    delimiter: ';',
                    kv_separator: ':',
                    field_map: BTreeMap::new(),
                },
            },
        ])
        .unwrap()
    })
}

fuzz_target!(|data: &[u8]| {
    let now = Timestamp::parse_utc("2026-11-30T12:00:00Z").unwrap();
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = CidrPrefix::parse(text);
        let _ = parse_delimited_kv_pairs(text, ';', ':');
        // Exercise bounded regex compilation against untrusted pattern strings too.
        let _ = SourceParserRegistry::compile(&[SourceParserProfile {
            name: "untrusted".to_owned(),
            source_cidrs: CidrAllowlist::default(),
            app_name: None,
            hostname: None,
            kind: SourceParserKind::Regex {
                pattern: text.to_owned(),
                field_map: BTreeMap::new(),
            },
        }]);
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
        let peer = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        if let Ok(ev) =
            normalize_network_event_with_profiles(&msg, peer, default_profiles(), &env, now)
        {
            assert!(ev.validate().is_ok());
        }
    }
});
